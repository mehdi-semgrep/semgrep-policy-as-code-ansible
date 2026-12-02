"""Document -> API bundles -> document."""
import copy

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core
from test_validate import GOOD

P = core.MANAGED_PREFIX


def by_slug(doc):
    return dict((p.get("slug"), p) for p in core.build(doc)["policies"]["policies"])


def test_only_sections_in_the_document_are_managed():
    assert set(core.build({"code": {"rulesets": []}})) == {"code"}
    assert set(core.build({"modes": {}})) == {"policies"}
    assert set(core.build({"policies": []})) == {"policies"}
    assert set(core.build(GOOD)) == {"code", "policies"}


def test_detection_bundle_and_exception_expansion():
    bundle = core.build(GOOD)["code"]
    assert bundle["rulesets"] == ["p/default"] and bundle["rules"] == ["r.one"] and bundle["disabled"] == ["r.two"]
    assert bundle["exceptions"] == [
        {"project": "group/app1", "exception_type": "exclude", "rule": "r.three", "rule_type": "rule"},
        {"project": "group/app1", "exception_type": "exclude", "rule": "p/default", "rule_type": "pack"},
        {"project_tag_name": "backend", "exception_type": "include", "rule": "r.three", "rule_type": "rule"},
    ]


def test_hand_written_policy_becomes_the_api_shape():
    policy = by_slug(GOOD)["block-criticals"]
    assert policy == {
        "slug": "block-criticals", "name": "Block criticals", "active": True,
        "filters": {"mode": "all", "conditions": [{"type": "severity", "values": ["critical"], "mode": "any"},
                                                  {"type": "rule", "values": ["r.one"], "mode": "none"}]},
        "actions": [{"type": "block", "config": {}}, {"type": "pr_comment", "config": {}},
                    {"type": "jira", "config": {"project": "SEC"}}],
    }


def test_policy_without_slug_or_active_sends_no_slug_and_active_true():
    policy = core.build({"policies": [{"name": "N", "conditions": [{"type": "severity", "values": ["high"]}],
                                       "actions": ["comment"]}]})["policies"]["policies"][0]
    assert "slug" not in policy and policy["active"] is True and policy["filters"]["mode"] == "all"


def test_modes_comment_and_block_become_policies():
    doc = {"modes": {"comment": {"rulesets": ["p/b", "p/a"], "rules": ["r.c"]}, "block": {"rulesets": ["p/x"], "rules": ["r.b"]}}}
    got = by_slug(doc)
    assert set(got) == {P + "comment-rulesets", P + "comment-rules", P + "block-rulesets", P + "block-rules"}
    assert got[P + "comment-rulesets"]["filters"]["conditions"] == [{"type": "ruleset", "values": ["p/a", "p/b"], "mode": "any"}]
    assert [a["type"] for a in got[P + "comment-rulesets"]["actions"]] == ["pr_comment"]
    assert got[P + "comment-rules"]["filters"]["conditions"] == [{"type": "rule", "values": ["r.c"], "mode": "any"}]
    assert [a["type"] for a in got[P + "block-rules"]["actions"]] == ["block", "pr_comment"]
    assert [a["type"] for a in got[P + "block-rulesets"]["actions"]] == ["block", "pr_comment"]
    assert all(p["active"] is True and p["filters"]["mode"] == "all" for p in got.values())


def test_a_rule_s_own_mode_wins_over_its_ruleset():
    doc = {"modes": {"monitor": {"rules": ["r.m"]}, "comment": {"rulesets": ["p/c"], "rules": ["r.c"]},
                     "block": {"rulesets": ["p/b"], "rules": ["r.b"]}}}
    got = by_slug(doc)
    # a block ruleset must not block rules set to monitor or comment
    assert got[P + "block-rulesets"]["filters"]["conditions"][1] == {"type": "rule", "values": ["r.c", "r.m"], "mode": "none"}
    # a comment ruleset must not comment on rules set to monitor; rules set to block are commented on anyway
    assert got[P + "comment-rulesets"]["filters"]["conditions"][1] == {"type": "rule", "values": ["r.m"], "mode": "none"}


def test_monitor_only_modes_generate_nothing():
    assert core.build({"modes": {"monitor": {"rulesets": ["p/a"], "rules": ["r.a"]}}})["policies"] == {"policies": []}


def test_generated_policies_come_after_hand_written_ones():
    slugs = [p.get("slug") for p in core.build(GOOD)["policies"]["policies"]]
    assert slugs == ["block-criticals", P + "block-rules", P + "comment-rulesets"]


def test_export_groups_exceptions_and_drops_output_only_fields():
    detection = {"code": {"deployment_slug": "x", "product": "code", "rulesets": ["p/a"], "rules": [], "disabled": ["r.d"],
                          "exceptions": [
                              {"exception_type": "exclude", "project": "g/a", "rule": "r.one", "rule_type": "rule"},
                              {"exception_type": "exclude", "project": "g/a", "rule": "p/a", "rule_type": "pack"},
                              {"exception_type": "include", "project": "g/a", "rule": "r.two", "rule_type": "rule"},
                              {"exception_type": "exclude", "project_tag_name": "t", "rule": "r.one", "rule_type": "rule"}]}}
    doc, warnings = core.to_document(detection, {"policies": []})
    assert warnings == []
    assert doc == {"code": {"rulesets": ["p/a"], "rules": [], "disabled": ["r.d"], "exceptions": [
        {"project": "g/a", "action": "exclude", "rules": ["r.one"], "rulesets": ["p/a"]},
        {"project": "g/a", "action": "include", "rules": ["r.two"]},
        {"tag": "t", "action": "exclude", "rules": ["r.one"]}]}, "policies": []}


def test_round_trip_document_to_bundles_and_back():
    bundles = core.build(GOOD)
    doc, warnings = core.to_document({"code": bundles["code"]}, bundles["policies"])
    assert warnings == []
    assert core.validate(doc) == []
    assert core.build(doc) == bundles
    assert doc["modes"] == {"monitor": {"rules": ["r.four"]}, "comment": {"rulesets": ["p/default"]}, "block": {"rules": ["r.one"]}}
    assert doc["policies"][0]["actions"] == ["block", "comment", {"type": "jira", "config": {"project": "SEC"}}]
    assert doc["policies"][0]["conditions"][1] == {"type": "rule", "values": ["r.one"], "mode": "none"}
    assert "match" not in doc["policies"][0]


def test_round_trip_with_every_mode_combination():
    doc = {"modes": {"monitor": {"rules": ["r.m"]}, "comment": {"rules": ["r.c"]}, "block": {"rulesets": ["p/b"]}}}
    bundles = core.build(doc)
    back, warnings = core.to_document({}, bundles["policies"])
    assert warnings == [] and core.build(back) == bundles
    assert back["modes"] == {"monitor": {"rules": ["r.m"]}, "comment": {"rules": ["r.c"]}, "block": {"rulesets": ["p/b"]}}


def test_match_any_and_inactive_survive_the_round_trip():
    doc = {"policies": [dict(copy.deepcopy(GOOD["policies"][0]), match="any", active=False)]}
    back, _ = core.to_document({}, core.build(doc)["policies"])
    assert back["policies"][0]["match"] == "any" and back["policies"][0]["active"] is False


def test_generated_policy_edited_on_the_platform_is_exported_as_is_with_a_warning():
    bundles = core.build({"modes": {"comment": {"rules": ["r.c"]}}})
    bundles["policies"]["policies"][0]["filters"]["conditions"].append({"type": "severity", "values": ["high"], "mode": "any"})
    doc, warnings = core.to_document({}, bundles["policies"])
    assert "modes" not in doc and doc["policies"][0]["slug"] == P + "comment-rules"
    assert len(warnings) == 1 and "changed outside this module" in warnings[0]
    assert "reserved" in " ".join(core.validate(doc))


def test_inactive_generated_policy_is_not_folded_into_modes():
    bundles = core.build({"modes": {"block": {"rules": ["r.b"]}}})
    bundles["policies"]["policies"][0]["active"] = False
    doc, warnings = core.to_document({}, bundles["policies"])
    assert "modes" not in doc and warnings
