"""The module checks the document itself, because the API accepts several mistakes silently."""
import pytest

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core

GOOD = {
    "code": {"rulesets": ["p/default"], "rules": ["r.one"], "disabled": ["r.two"],
             "exceptions": [{"project": "group/app1", "action": "exclude", "rules": ["r.three"], "rulesets": ["p/default"]},
                            {"tag": "backend", "action": "include", "rules": ["r.three"]}]},
    "modes": {"comment": {"rulesets": ["p/default"]}, "block": {"rules": ["r.one"]}, "monitor": {"rules": ["r.four"]}},
    "policies": [{"name": "Block criticals", "slug": "block-criticals", "active": True, "match": "all",
                  "conditions": [{"type": "severity", "values": ["critical"]}, {"type": "rule", "values": ["r.one"], "mode": "none"}],
                  "actions": ["block", "comment", {"type": "jira", "config": {"project": "SEC"}}]}],
}


def errs(doc):
    return " | ".join(core.validate(doc))


def edit(path, value, base=GOOD):
    import copy
    doc = copy.deepcopy(base)
    node = doc
    for step in path[:-1]:
        node = node[step]
    if value is KeyError:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return doc


def test_good_document_has_no_errors():
    assert core.validate(GOOD) == []


def test_not_a_mapping():
    assert "must be a mapping" in errs(["code"])


def test_empty_document_manages_nothing():
    assert "manages nothing" in errs({})


@pytest.mark.parametrize("path,where", [
    (("rulsets",), "policy: unknown key `rulsets`"),
    (("code", "disable"), "code: unknown key `disable`"),
    (("code", "exceptions", 0, "rule"), "code.exceptions[1]: unknown key `rule`"),
    (("modes", "blok"), "modes: unknown key `blok`"),
    (("modes", "block", "rule"), "modes.block: unknown key `rule`"),
    (("policies", 0, "filters"), "policies[1]: unknown key `filters`"),
    (("policies", 0, "conditions", 0, "value"), "conditions[1]: unknown key `value`"),
    (("policies", 0, "actions", 2, "settings"), "actions[3]: unknown key `settings`"),
])
def test_unknown_keys_are_refused_at_every_level(path, where):
    assert where in errs(edit(path, 1))


def test_rule_enabled_and_disabled():
    assert "rule `r.one` is both in `rules` and in `disabled`" in errs(edit(("code", "disabled"), ["r.one"]))


def test_rulesets_key_is_required_so_a_typo_cannot_empty_the_policy():
    assert "`rulesets` is required" in errs(edit(("code", "rulesets"), KeyError))
    assert core.validate({"code": {"rulesets": []}}) == []


@pytest.mark.parametrize("value,message", [
    ("p/default", "code.rulesets must be a list"),
    (["p/default", ""], "non-empty string"),
    (["p/default", " p/x"], "non-empty string"),
    (["p/default", 3], "non-empty string"),
    (["p/default", "p/default"], "`p/default` is listed twice"),
])
def test_name_lists(value, message):
    assert message in errs(edit(("code", "rulesets"), value))


@pytest.mark.parametrize("exception,message", [
    ("x", "must be a mapping"),
    ({"action": "exclude", "rules": ["r.one"]}, "exactly one of `project` or `tag`"),
    ({"project": "a", "tag": "b", "action": "exclude", "rules": ["r.one"]}, "exactly one of `project` or `tag`"),
    ({"project": "", "action": "exclude", "rules": ["r.one"]}, "`project` must be a non-empty string"),
    ({"project": "a", "action": "skip", "rules": ["r.one"]}, "`action` must be `include` or `exclude`"),
    ({"project": "a", "rules": ["r.one"]}, "`action` must be `include` or `exclude`"),
    ({"project": "a", "action": "exclude"}, "names no rule and no ruleset"),
    ({"project": "a", "action": "exclude", "rules": []}, "names no rule and no ruleset"),
    ({"project": "a", "action": "exclude", "rules": "r.one"}, "rules must be a list"),
])
def test_malformed_exception(exception, message):
    assert message in errs({"code": {"rulesets": [], "exceptions": [exception]}})


def test_exceptions_must_be_a_list():
    assert "code.exceptions must be a list" in errs({"code": {"rulesets": [], "exceptions": {"project": "a"}}})


def test_two_exceptions_for_the_same_rule_and_target():
    doc = {"code": {"rulesets": [], "exceptions": [{"project": "a", "action": "exclude", "rules": ["r.one"]},
                                                   {"project": "a", "action": "include", "rules": ["r.one"]}]}}
    assert "already has an exception for project `a` (in exceptions[1])" in errs(doc)
    doc["code"]["exceptions"][1]["project"] = "b"
    assert core.validate(doc) == []


@pytest.mark.parametrize("path,value,message", [
    ((0, "name"), KeyError, "`name` is required"),
    ((0, "slug"), "Block Criticals", "`slug` must be lower-case"),
    ((0, "slug"), "managed-mode-block-rules", "reserved for the policies generated from `modes`"),
    ((0, "active"), "yes", "`active` must be true or false"),
    ((0, "match"), "some", "`match` must be `all` or `any`"),
    ((0, "conditions"), [], "`conditions` must be a non-empty list"),
    ((0, "conditions"), KeyError, "`conditions` must be a non-empty list"),
    ((0, "conditions", 0, "type"), KeyError, "`type` is required"),
    ((0, "conditions", 0, "values"), [], "`values` must be a non-empty list of strings"),
    ((0, "conditions", 0, "values"), [True], "`values` must be a non-empty list of strings"),
    ((0, "conditions", 0, "mode"), "all", "`mode` must be `any` or `none`"),
    ((0, "actions"), [], "`actions` must be a non-empty list"),
    ((0, "actions"), ["block"], "`block` needs `comment`"),
    ((0, "actions"), ["comment", "pr_comment"], "action `pr_comment` is listed twice"),
    ((0, "actions"), [{"config": {}}], "`type` is required"),
    ((0, "actions"), [{"type": "jira", "config": "x"}], "`config` must be a mapping"),
    ((0, "actions"), [3], "must be an action name"),
])
def test_malformed_policy(path, value, message):
    assert message in errs(edit(("policies",) + path, value))


def test_policies_must_be_a_list_of_mappings():
    assert "policies must be a list" in errs({"policies": {"name": "x"}})
    assert "policies[1] must be a mapping" in errs({"policies": ["x"]})


def test_two_policies_with_the_same_slug_even_when_one_is_derived_from_the_name():
    policy = GOOD["policies"][0]
    other = dict(policy, name="Block  Criticals!")
    del other["slug"]
    assert "slug `block-criticals` is already used by policies[1]" in errs({"policies": [policy, other]})


def test_block_with_pr_comment_spelling_is_accepted():
    assert core.validate(edit(("policies", 0, "actions"), ["block", "pr_comment"])) == []


@pytest.mark.parametrize("modes,message", [
    ("block", "modes must be a mapping"),
    ({"block": ["r.one"]}, "modes.block must be a mapping"),
    ({"block": {"rules": ["r.one"]}, "comment": {"rules": ["r.one"]}}, "`r.one` is also under modes.comment"),
    ({"monitor": {"rules": ["r.one"]}, "block": {"rules": ["r.one"]}}, "`r.one` is also under modes.monitor"),
    ({"comment": {"rulesets": ["p/extra"]}}, "`p/extra` is not in the `rulesets` of any detection section"),
    ({"comment": {"rules": ["r.two"]}}, "`r.two` is in `disabled`"),
    ({"comment": {"rules": ["r.one", "r.one"]}}, "listed twice"),
])
def test_malformed_modes(modes, message):
    assert message in errs(edit(("modes",), modes))


def test_modes_ruleset_check_is_skipped_when_no_detection_section_is_managed():
    assert core.validate({"modes": {"comment": {"rulesets": ["p/extra"]}}}) == []


def test_a_ruleset_and_a_rule_may_share_a_name_across_kinds():
    assert core.validate({"modes": {"comment": {"rulesets": ["x"]}, "block": {"rules": ["x"]}}}) == []


def test_all_errors_are_reported_together():
    doc = {"code": {"rulesets": "x", "rules": ["a"], "disabled": ["a"]}, "bogus": 1, "policies": [{"name": "n"}]}
    found = core.validate(doc)
    assert len(found) >= 4
