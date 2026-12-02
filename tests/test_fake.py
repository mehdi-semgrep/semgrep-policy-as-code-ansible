"""The in-memory Semgrep must keep the behaviours seen on the real API (PLAN.md, policy dry-run spike)."""
from fake import FakeSemgrep

B = "/api/policies/v2/deployments/1/"
CODE = {"rulesets": ["p/comment", "p/default"], "rules": [], "disabled": [], "exceptions": []}


def dry(fake, path, bundle):
    return fake("POST", B + path + ":dryRun", {"bundle": bundle}, {})


def test_no_change_dry_run_returns_four_empty_lists():
    fake = FakeSemgrep()
    status, body = dry(fake, "detection-policy/code", CODE)
    assert status == 200 and [body[k] for k in ("creates", "updates", "deletes", "validation_errors")] == [[], [], [], []]
    assert body["state_version"] == fake("GET", B + "detection-policy/code", None, {})[1]["state_version"]


def test_errors_come_inside_a_200_all_at_once_with_an_empty_diff():
    status, body = dry(FakeSemgrep(), "detection-policy/code", dict(CODE, rulesets=["p/nope"], rules=["no.rule"], disabled=["no.two"]))
    assert status == 200 and body["updates"] == []
    assert sorted(e["context"]["value"] for e in body["validation_errors"]) == ["no.rule", "no.two", "p/nope"]
    assert set(e["code"] for e in body["validation_errors"]) == {"UNKNOWN_REFERENCE"}


def test_unknown_keys_are_ignored_and_order_and_duplicates_are_not_a_change():
    fake = FakeSemgrep()
    bundle = {"rulesets": ["p/default", "p/comment", "p/default"], "rulsets": ["p/extra"], "bogus": 1}
    assert dry(fake, "detection-policy/code", bundle)[1]["updates"] == []


def test_rule_enabled_and_disabled_is_accepted():
    body = dry(FakeSemgrep(), "detection-policy/code", dict(CODE, rules=["r.one"], disabled=["r.one"]))[1]
    assert body["validation_errors"] == [] and len(body["updates"]) == 1


def test_detection_change_is_one_update_with_whole_lists():
    body = dry(FakeSemgrep(), "detection-policy/code", dict(CODE, rulesets=["p/default", "p/extra"], disabled=["r.one"]))[1]
    assert len(body["updates"]) == 1 and body["updates"][0]["kind"] == "DetectionPolicy"
    assert body["updates"][0]["before"]["rulesets"] == ["p/comment", "p/default"]
    assert body["updates"][0]["after"] == {"rulesets": ["p/default", "p/extra"], "rules": [], "disabled": ["r.one"]}


def test_malformed_exception_is_the_one_http_400():
    exc = {"exception_type": "exclude", "project": "group/app1", "rule": "", "rule_type": "rule"}
    status, body = dry(FakeSemgrep(), "detection-policy/code", dict(CODE, exceptions=[exc]))
    assert status == 400 and body["violations"] == ["rule must not be empty"]
    status, body = dry(FakeSemgrep(), "detection-policy/code", dict(CODE, exceptions=[dict(exc, rule="r.one", rule_type="ruleset")]))
    assert status == 400 and body["violations"] == ["rule_type must be one of: rule, pack"]


def test_leaving_a_policy_out_deletes_it_and_put_replaces_the_whole_bundle():
    fake = FakeSemgrep()
    body = dry(fake, "remediation-policies", {"policies": []})[1]
    assert [d["key"]["slug"] for d in body["deletes"]] == ["default-block-malicious-dependencies"]
    version = fake.version("policies")
    assert fake("PUT", B + "remediation-policies", {"bundle": {"policies": []}}, {"If-Match": version})[0] == 200
    assert fake.policies == []


def test_block_without_comment_and_slug_from_name():
    policy = {"name": "Mode comment rules", "filters": {"conditions": [{"type": "rule", "values": ["r.one"]}]},
              "actions": [{"type": "block"}]}
    body = dry(FakeSemgrep(), "remediation-policies", {"policies": [policy]})[1]
    assert body["validation_errors"][0]["code"] == "MISSING_DEPENDENT_ACTION"
    assert body["validation_errors"][0]["policy_slug"] == "mode-comment-rules"


def test_version_checks_on_write():
    fake = FakeSemgrep()
    assert fake("PUT", B + "detection-policy/code", {"bundle": CODE}, {})[1]["code"] == "IF_MATCH_REQUIRED"
    status, body = fake("PUT", B + "detection-policy/code", {"bundle": CODE}, {"If-Match": "stale"})
    assert status == 409 and body["code"] == "STATE_VERSION_MISMATCH"
    before = fake.version("code")
    status, body = fake("PUT", B + "detection-policy/code", {"bundle": dict(CODE, rules=["r.one"])}, {"If-Match": before})
    assert status == 200 and body["state_version"] != before and fake.detection["code"]["rules"] == ["r.one"]


def test_product_not_enabled_is_a_404_with_a_code():
    status, body = FakeSemgrep()("GET", B + "detection-policy/secrets", None, {})
    assert status == 404 and body == {"error": "Semgrep Secrets is not enabled for this deployment.",
                                      "code": "PRODUCT_NOT_ENABLED", "product": "secrets"}
