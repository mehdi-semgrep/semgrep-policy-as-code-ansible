"""Plan and apply against the in-memory Semgrep."""
import copy

import pytest

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core

P = core.MANAGED_PREFIX
DEFAULT = "default-block-malicious-dependencies"


def puts(fake):
    return [entry for entry in fake.log if entry[0] == "PUT"]


def stop(client, doc, **kw):
    with pytest.raises(core.Stop) as caught:
        core.reconcile(client, doc, **kw)
    return caught.value


# ---- export and no change ----------------------------------------------------

def test_export_gives_a_valid_document_that_changes_nothing(fake, client, doc):
    assert core.validate(doc) == []
    assert doc["code"]["rulesets"] == ["p/comment", "p/default"]
    assert [p["slug"] for p in doc["policies"]] == [DEFAULT]
    assert doc["policies"][0]["actions"] == ["block", "comment"]
    assert "secrets" not in doc and "modes" not in doc
    for check in (True, False):
        result = core.reconcile(client, doc, check_mode=check)
        assert result["changed"] is False and result["applied"] == [] and result["diff_text"] == ""
        assert result["counts"] == {"creates": 0, "updates": 0, "deletes": 0}
    assert puts(fake) == []


def test_export_reports_products_that_are_not_switched_on(client):
    result = core.export(client)
    assert result["left_out"] == [{"bundle": "secrets", "reason": "product not enabled"}]
    assert set(result["state_versions"]) == {"code", "policies"} and result["changed"] is False


def test_export_includes_secrets_when_enabled(fake, client):
    fake.enabled.add("secrets")
    assert core.export(client)["policy"]["secrets"]["rulesets"] == ["p/secrets"]


# ---- check mode and the diff ----------------------------------------------------

def test_check_mode_reports_the_change_and_writes_nothing(fake, client, doc):
    before = fake.snapshot()
    doc["code"]["rulesets"] = ["p/default", "p/extra"]
    doc["code"]["rules"] = ["r.one"]
    doc["code"]["disabled"] = ["r.two"]
    result = core.reconcile(client, doc, check_mode=True)
    assert result["changed"] is True and result["applied"] == []
    assert result["counts"] == {"creates": 0, "updates": 1, "deletes": 0}
    change = result["changes"]["code"]
    assert change["rulesets_added"] == ["p/extra"] and change["rulesets_removed"] == ["p/comment"]
    assert change["rules_added"] == ["r.one"] and change["rules_removed"] == []
    assert change["disabled"] == ["r.two"] and change["enabled"] == []
    assert result["diff_text"] == ("code detection policy:\n  + ruleset p/extra\n  - ruleset p/comment\n"
                                   "  + rule r.one\n  - disabled: r.two\n")
    assert puts(fake) == [] and fake.snapshot() == before


def test_diff_shows_rules_removed_and_enabled_again(fake, client, doc):
    fake.detection["code"].update(rules=["r.one", "r.three"], disabled=["r.two"])
    doc["code"]["rules"] = ["r.three"]
    result = core.reconcile(client, doc, check_mode=True)
    assert result["changes"]["code"]["rules_removed"] == ["r.one"] and result["changes"]["code"]["enabled"] == ["r.two"]
    assert "  - rule r.one\n  + enabled again: r.two\n" in result["diff_text"]


def test_changed_follows_the_api_not_the_text_of_the_document(fake, client, doc):
    doc["code"]["rulesets"] = ["p/default", "p/comment"]  # other order
    assert core.reconcile(client, doc, check_mode=True)["changed"] is False


def test_exception_changes_are_listed_one_by_one(fake, client, doc):
    fake.detection["code"]["exceptions"] = [
        {"exception_type": "exclude", "project": "group/app1", "rule": "r.one", "rule_type": "rule"},
        {"exception_type": "exclude", "project_tag_name": "legacy", "rule": "p/default", "rule_type": "pack"}]
    doc["code"]["exceptions"] = [{"project": "group/app1", "action": "include", "rules": ["r.one"]},
                                 {"tag": "backend", "action": "exclude", "rules": ["r.two"]}]
    result = core.reconcile(client, doc, check_mode=True)
    change = result["changes"]["code"]
    assert change["exceptions_added"] == ["exclude rule `r.two` on tag `backend`"]
    assert change["exceptions_removed"] == ["exclude ruleset `p/default` on tag `legacy`"]
    assert change["exceptions_changed"] == ["include rule `r.one` on project `group/app1` (was exclude)"]
    assert result["counts"] == {"creates": 1, "updates": 1, "deletes": 1}
    assert "  + exception: exclude rule `r.two` on tag `backend`" in result["diff_text"]
    assert "  ~ exception: include rule `r.one` on project `group/app1` (was exclude)" in result["diff_text"]


def test_policy_create_update_delete_in_the_diff(fake, client, doc):
    fake.policies.append({"slug": "old", "name": "Old", "active": True,
                          "filters": {"mode": "all", "conditions": [{"type": "severity", "values": ["low"], "mode": "any"}]},
                          "actions": [{"type": "pr_comment", "config": {}}]})
    doc["policies"][0]["active"] = False
    doc["policies"][0]["conditions"][0]["values"] = ["sca", "sast"]
    doc["policies"][0]["actions"] = ["comment"]
    doc["policies"].append({"name": "New one", "conditions": [{"type": "severity", "values": ["high"]},
                                                              {"type": "rule", "values": ["r.one"], "mode": "none"}],
                            "actions": ["comment"]})
    result = core.reconcile(client, doc, check_mode=True, allow_policy_removal=True)
    change = result["changes"]["policies"]
    assert [c["slug"] for c in change["created"]] == ["new-one"]
    assert change["created"][0]["summary"] == "comment when severity is any of [high] and rule is none of [r.one]"
    assert change["updated"][0]["slug"] == DEFAULT
    assert change["updated"][0]["fields"] == ["active: True -> False", "condition product is any of: +sast", "action removed: block"]
    assert [d["slug"] for d in change["deleted"]] == ["old"]
    text = result["diff_text"]
    assert "comment/block policies:\n  + new-one \"New one\": comment when" in text
    assert "  ~ %s \"Default - Block Malicious Dependencies\":\n      active: True -> False\n" % DEFAULT in text
    assert "  - old \"Old\": comment when severity is any of [low]\n" in text


def test_policy_field_changes_cover_name_match_and_conditions(fake, client, doc):
    doc["policies"][0].update(name="Renamed", match="any")
    doc["policies"][0]["conditions"] = [{"type": "product", "values": ["sca"]}, {"type": "severity", "values": ["high"]}]
    doc["policies"][0]["actions"] = ["block", "comment", "jira"]
    fields = core.reconcile(client, doc, check_mode=True)["changes"]["policies"]["updated"][0]["fields"]
    assert fields == ["name: 'Default - Block Malicious Dependencies' -> 'Renamed'", "match: all -> any",
                      "condition removed: malicious_dependency is any of [malicious]",
                      "condition added: severity is any of [high]", "action added: jira"]


# ---- apply ------------------------------------------------------------------

def test_apply_makes_the_change_and_a_second_run_reports_none(fake, client, doc):
    doc["code"]["rulesets"] = ["p/default", "p/extra"]
    doc["code"]["exceptions"] = [{"tag": "backend", "action": "exclude", "rules": ["r.two"], "rulesets": ["p/extra"]}]
    doc["modes"] = {"block": {"rules": ["r.one"]}, "comment": {"rulesets": ["p/extra"]}}
    read = fake.version("code")
    result = core.reconcile(client, doc)
    assert result["changed"] is True and result["applied"] == ["code", "policies"]
    assert fake.detection["code"]["rulesets"] == ["p/default", "p/extra"]
    assert len(fake.detection["code"]["exceptions"]) == 2
    assert [p["slug"] for p in fake.policies] == [DEFAULT, P + "block-rules", P + "comment-rulesets"]
    assert result["state_versions"]["code"] == {"read": read, "written": fake.version("code")}
    assert [p[2]["If-Match"] for p in puts(fake)] == [read, result["state_versions"]["policies"]["read"]]
    again = core.reconcile(client, doc)
    assert again["changed"] is False and again["applied"] == [] and len(puts(fake)) == 2


def test_only_bundles_that_differ_are_written(fake, client, doc):
    doc["modes"] = {"comment": {"rulesets": ["p/default"]}}
    result = core.reconcile(client, doc)
    assert result["applied"] == ["policies"] and [p[1].rsplit("/", 1)[1] for p in puts(fake)] == ["remediation-policies"]


def test_a_section_missing_from_the_document_is_not_touched_or_even_read(fake, client):
    result = core.reconcile(client, {"code": {"rulesets": ["p/default"]}})
    assert result["applied"] == ["code"] and "policies" not in result["changes"]
    assert not any("remediation" in entry[1] for entry in fake.log)
    assert len(fake.policies) == 1


def test_moving_a_rule_between_modes_and_back_to_monitor(fake, client, doc):
    doc["modes"] = {"block": {"rules": ["r.one"]}}
    core.reconcile(client, doc)
    assert [p["slug"] for p in fake.policies] == [DEFAULT, P + "block-rules"]
    doc["modes"] = {"comment": {"rules": ["r.one"]}}
    result = core.reconcile(client, doc)
    assert [p["slug"] for p in fake.policies] == [DEFAULT, P + "comment-rules"]
    assert result["counts"] == {"creates": 1, "updates": 0, "deletes": 1}
    # back to monitor: the generated policy goes away without allow_policy_removal
    doc["modes"] = {}
    result = core.reconcile(client, doc)
    assert [p["slug"] for p in fake.policies] == [DEFAULT]
    assert "  - %scomment-rules" % P in result["diff_text"]


# ---- the API's in-band validation errors ------------------------------------------

def test_validation_errors_inside_a_200_fail_the_run_and_nothing_is_written(fake, client, doc):
    doc["code"]["rules"] = ["no.such.rule"]
    doc["code"]["rulesets"] = ["p/default", "p/nope"]
    doc["policies"].append({"name": "Bad", "conditions": [{"type": "bogus", "values": ["x"]}], "actions": ["comment"]})
    for check in (True, False):
        err = stop(client, doc, check_mode=check)
        assert "validation errors" in err.msg and "nothing was written" in err.msg
        assert len(err.details["validation_errors"]) == 3  # every bundle's errors, in one go
        text = " | ".join(err.details["validation_errors"])
        assert "code detection policy: UNKNOWN_REFERENCE" in text and "(kind=rule, value=no.such.rule)" in text
        assert "(kind=ruleset, value=p/nope)" in text
        assert "comment/block policies: UNSUPPORTED_CONDITION_TYPE [bad]" in text
        assert err.msg.count("do not exist in this deployment") == 1  # the API's sentence once, then the values
        assert "[rule no.such.rule; ruleset p/nope]" in err.msg and "validation errors (3)" in err.msg
    assert puts(fake) == []


def test_a_valid_bundle_is_not_written_when_another_bundle_is_invalid(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    doc["policies"].append({"name": "Bad", "conditions": [{"type": "rule", "values": ["no.such"]}], "actions": ["comment"]})
    stop(client, doc)
    assert puts(fake) == [] and fake.detection["code"]["rules"] == []


def test_http_400_from_the_api_is_reported_with_its_violations(fake, client, doc):
    fake.fail_with = None
    bundles_before = fake.snapshot()
    original = fake._parse_detection
    fake._parse_detection = lambda bundle: (400, {"error": "Invalid request", "violations": ["rule must not be empty"]}, None)
    err = stop(client, doc)
    assert "rejected the code detection policy (HTTP 400): rule must not be empty" in err.msg
    fake._parse_detection = original
    assert fake.snapshot() == bundles_before


# ---- the omission guard ----------------------------------------------------------

def test_policy_on_the_platform_but_not_in_the_document_stops_the_run(fake, client, doc):
    before = fake.snapshot()
    doc["policies"] = []
    doc["code"]["rules"] = ["r.one"]  # a legitimate change in another bundle must not go through either
    for check in (True, False):
        err = stop(client, doc, check_mode=check)
        assert err.msg.startswith("Stopped: 1 comment/block policy is on the platform but not in the policy document")
        assert DEFAULT in err.msg and "allow_policy_removal" in err.msg
        assert err.details["would_delete"] == [DEFAULT]
        assert "  - %s" % DEFAULT in err.details["diff_text"]
    assert puts(fake) == [] and fake.snapshot() == before


def test_guard_also_fires_when_only_modes_is_given(fake, client):
    err = stop(client, {"modes": {"comment": {"rulesets": ["p/default"]}}})
    assert err.details["would_delete"] == [DEFAULT] and puts(fake) == []


def test_removal_happens_only_when_allowed(fake, client, doc):
    doc["policies"] = []
    result = core.reconcile(client, doc, allow_policy_removal=True)
    assert result["changed"] is True and fake.policies == []
    assert [d["slug"] for d in result["changes"]["policies"]["deleted"]] == [DEFAULT]


def test_guard_lists_every_policy_that_would_go(fake, client, doc):
    fake.policies.append(dict(copy.deepcopy(fake.policies[0]), slug="second", name="Second"))
    doc["policies"] = []
    err = stop(client, doc)
    assert err.details["would_delete"] == [DEFAULT, "second"] and "2 comment/block policies are" in err.msg


# ---- versions -----------------------------------------------------------------------

def test_change_on_the_platform_between_read_and_dry_run_is_a_conflict(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    fake.change_after_read = "code"
    err = stop(client, doc)
    assert "Version conflict on the code detection policy" in err.msg and err.details["code"] == "STATE_VERSION_MISMATCH"
    assert puts(fake) == []


def test_stale_version_on_write_is_reported_and_not_retried(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    real = fake.__call__

    def racing(method, path, body, headers):
        if method == "PUT":
            fake.touch("code")  # someone saves in the UI just before our write lands
        return real(method, path, body, headers)

    err = stop(core.Client(racing, 1), doc)
    assert "Version conflict on the code detection policy" in err.msg and "HTTP 409 STATE_VERSION_MISMATCH" in err.msg
    assert "current version %s" % fake.version("code") in err.msg and "Nothing was written to it" in err.msg
    assert len(puts(fake)) == 1 and fake.detection["code"]["rules"] == []


def test_if_match_carries_the_version_that_was_read(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    version = fake.version("code")
    core.reconcile(client, doc)
    assert puts(fake)[0][2] == {"If-Match": version}


def test_missing_if_match_answer_is_explained(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    fake.drop_if_match = True
    err = stop(client, doc)
    assert "Version check refused" in err.msg and "428 IF_MATCH_REQUIRED" in err.msg and len(puts(fake)) == 1


def test_conflict_on_the_second_bundle_says_what_was_already_written(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    doc["modes"] = {"comment": {"rules": ["r.one"]}}
    real = fake.__call__

    def racing(method, path, body, headers):
        if method == "PUT" and "remediation" in path:
            fake.touch("policies")
        return real(method, path, body, headers)

    err = stop(core.Client(racing, 1), doc)
    assert "Version conflict on the comment/block policies" in err.msg
    assert "Already written in this run: code detection policy." in err.msg and err.details["applied"] == ["code"]


# ---- products not switched on ----------------------------------------------------------

def test_section_for_a_product_that_is_off_fails_with_a_clear_message(fake, client, doc):
    doc["secrets"] = {"rulesets": ["p/secrets"]}
    doc["code"]["rules"] = ["r.one"]
    err = stop(client, doc)
    assert err.msg.startswith("Semgrep Secrets is not switched on for this deployment")
    assert "Remove the `secrets` section" in err.msg and err.details["code"] == "PRODUCT_NOT_ENABLED"
    assert puts(fake) == []


def test_section_for_a_product_that_is_off_can_be_skipped(fake, client, doc):
    doc["secrets"] = {"rulesets": ["p/secrets"]}
    doc["code"]["rules"] = ["r.one"]
    result = core.reconcile(client, doc, skip_products_not_enabled=True)
    assert result["left_out"] == [{"bundle": "secrets", "reason": "product not enabled"}]
    assert result["applied"] == ["code"] and len(result["warnings"]) == 1


def test_secrets_is_managed_when_enabled(fake, client, doc):
    fake.enabled.add("secrets")
    doc["secrets"] = {"rulesets": ["p/secrets"], "disabled": ["s.secret-one"]}
    result = core.reconcile(client, doc)
    assert result["applied"] == ["secrets"] and fake.detection["secrets"]["disabled"] == ["s.secret-one"]
    assert result["diff_text"] == "secrets detection policy:\n  - disabled: s.secret-one\n"


# ---- other failures ---------------------------------------------------------------------

def test_invalid_document_makes_no_api_call(fake, client):
    with pytest.raises(core.InputError) as caught:
        core.reconcile(client, {"code": {"rulesets": [], "rules": ["r.one"], "disabled": ["r.one"]}, "polices": []})
    assert len(caught.value.errors) == 2 and fake.log == []


@pytest.mark.parametrize("answer,text", [
    ((401, {"error": "Unauthorized"}), "refused the token (HTTP 401)"),
    ((403, {"error": "Forbidden"}), "refused the request (HTTP 403). The token is wrong"),
    ((403, ""), "(API: no detail given)"),
    ((404, {"error": "Not found"}), "Check the deployment id"),
    ((403, {"error": "x", "code": "DEPLOYMENT_NOT_MIGRATED"}), "not on unified policies"),
    ((503, "<html>gateway</html>"), "HTTP 503"),
    ((-1, {"error": "timed out"}), "Could not reach Semgrep"),
])
def test_http_failures_are_explained(fake, client, doc, answer, text):
    fake.fail_with = answer
    assert text in stop(client, doc).msg
    with pytest.raises(core.Stop) as caught:
        core.export(client)
    assert text in caught.value.msg


def test_answer_without_a_version_is_refused(fake, client, doc):
    fake.fail_with = (200, {"bundle": {}})
    assert "no bundle or no state_version" in stop(client, doc).msg


def test_write_that_is_accepted_but_not_stored_is_caught(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    fake.ignore_writes = True
    err = stop(client, doc)
    assert "still differs from the document afterwards (1 change(s) left)" in err.msg
    fake.ignore_writes = False
    assert core.reconcile(client, doc, verify=False)["applied"] == ["code"]


def test_write_refused_for_a_reference_names_it(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    real = fake.__call__

    def vanish(method, path, body, headers):
        if method == "PUT":
            fake.rules.discard("r.one")  # the rule disappears between the dry-run and the write
        return real(method, path, body, headers)

    err = stop(core.Client(vanish, 1), doc)
    assert "unknown rule `r.one`" in err.msg and "HTTP 400 UNKNOWN_REFERENCE" in err.msg


def test_if_match_is_the_read_version_even_when_the_dry_run_gives_none(fake, client, doc):
    doc["code"]["rules"] = ["r.one"]
    real = fake.__call__

    def bare(method, path, body, headers):
        status, answer = real(method, path, body, headers)
        if path.endswith(":dryRun"):
            answer.pop("state_version", None)
        return status, answer

    version = fake.version("code")
    assert core.reconcile(core.Client(bare, 1), doc)["applied"] == ["code"]
    assert puts(fake)[0][2] == {"If-Match": version}


# ---- a 409 is a version conflict only when the API says so -------------------------------

def test_reserved_slug_is_not_reported_as_a_version_conflict(fake, client, doc):
    fake.reserved_slugs = {"semgrep-default"}
    doc["policies"].append({"name": "Mine", "slug": "semgrep-default", "conditions": [{"type": "severity", "values": ["high"]}],
                            "actions": ["comment"]})
    err = stop(client, doc)
    assert "HTTP 409 RESERVED_SLUG" in err.msg and "Give that policy another `slug`" in err.msg
    assert "Version conflict" not in err.msg and err.details["code"] == "RESERVED_SLUG"
    assert len(fake.policies) == 1


@pytest.mark.parametrize("body,conflict", [({"error": "x"}, True), ({"error": "x", "code": "STATE_VERSION_MISMATCH"}, True),
                                           ({"error": "x", "code": "SOMETHING_NEW"}, False)])
def test_other_409_answers(fake, client, doc, body, conflict):
    doc["code"]["rules"] = ["r.one"]
    real = fake.__call__
    refused = lambda method, path, b, headers: (409, dict(body)) if method == "PUT" else real(method, path, b, headers)
    err = stop(core.Client(refused, 1), doc)
    assert ("Version conflict" in err.msg) is conflict
    if not conflict:
        assert "HTTP 409 SOMETHING_NEW" in err.msg


# ---- drift check ---------------------------------------------------------------------------

def test_drift_check_passes_when_in_sync_and_never_writes(fake, client, doc):
    result = core.reconcile(client, doc, compare_only=True)
    assert result["changed"] is False and result["applied"] == [] and puts(fake) == []


def test_drift_check_fails_on_a_difference_and_never_writes(fake, client, doc):
    before = fake.snapshot()
    fake.detection["code"]["disabled"] = ["r.two"]  # someone switched a rule off in the UI
    doc["code"]["rules"] = ["r.one"]                # and the document is ahead on another point
    for check in (True, False):
        err = stop(client, doc, check_mode=check, compare_only=True)
        assert err.msg.startswith("Drift: the platform differs from the policy document in 1 place(s) (code detection policy)")
        assert "Nothing was written" in err.msg
        assert err.details["difference"] == ["code detection policy:", "  + rule r.one", "  + enabled again: r.two"]
        assert err.details["counts"] == {"creates": 0, "updates": 1, "deletes": 0}
    assert puts(fake) == [] and fake.detection["code"]["disabled"] == ["r.two"] and before[0]["code"]["rules"] == []


def test_drift_check_reports_a_policy_added_on_the_platform_as_drift_not_as_the_removal_guard(fake, client, doc):
    fake.policies.append({"slug": "made-by-hand", "name": "Made by hand", "active": True,
                          "filters": {"mode": "all", "conditions": [{"type": "severity", "values": ["low"], "mode": "any"}]},
                          "actions": [{"type": "pr_comment", "config": {}}]})
    err = stop(client, doc, compare_only=True, allow_policy_removal=True)
    assert err.msg.startswith("Drift:") and "comment/block policies" in err.msg
    assert any("- made-by-hand" in line for line in err.details["difference"]) and len(fake.policies) == 2


def test_drift_check_still_reports_validation_errors_as_such(fake, client, doc):
    doc["code"]["rules"] = ["no.such"]
    err = stop(client, doc, compare_only=True)
    assert "validation errors" in err.msg and not err.msg.startswith("Drift")


def test_removal_guard_lists_the_difference(fake, client, doc):
    doc["policies"] = []
    assert any(DEFAULT in line for line in stop(client, doc).details["difference"])


# ---- validation only -----------------------------------------------------------------------

def test_check_document_makes_no_call(fake, doc):
    doc["modes"] = {"comment": {"rulesets": ["p/default"]}}
    del fake.log[:]  # the fixture read the platform to build `doc`
    assert core.check_document(doc) == {"changed": False, "sections": ["code", "modes", "policies"], "bundles": ["code", "policies"]}
    with pytest.raises(core.InputError):
        core.check_document({"code": {"rules": ["r.one"]}})
    assert fake.log == []
