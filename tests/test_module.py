"""The Ansible module itself: arguments, check and diff mode, failures, the token."""
import io
import json

import pytest
from ansible.module_utils import basic
from ansible.module_utils.testing import patch_module_args

from ansible_collections.semgrep.policy_as_code.plugins.modules import semgrep_policy as mod
from fake import FakeSemgrep

TOKEN = "good-token"


class Done(Exception):
    def __init__(self, failed, result):
        self.failed, self.result = failed, result


@pytest.fixture
def fake(monkeypatch):
    fake = FakeSemgrep()
    fake.sent = []

    def fetch_url(module, url, data=None, headers=None, method=None, timeout=None):
        assert url.startswith("https://semgrep.dev/") and timeout == module.params["timeout"]
        fake.sent.append((method, url, data, dict(headers)))
        status, body = fake(method, url[len("https://semgrep.dev"):], json.loads(data) if data else None, headers)
        raw = json.dumps(body).encode() if not isinstance(body, str) else body.encode()
        if status >= 400:  # Ansible's helper hands error bodies over in `info`
            return None, {"status": status, "body": raw, "msg": "HTTP Error %d" % status}
        if status <= 0:
            return None, {"status": status, "msg": body["error"]}
        return io.BytesIO(raw), {"status": status, "msg": "OK"}

    monkeypatch.setattr(mod, "fetch_url", fetch_url)
    monkeypatch.setattr(basic.AnsibleModule, "exit_json", lambda self, **kw: (_ for _ in ()).throw(Done(False, kw)))
    monkeypatch.setattr(basic.AnsibleModule, "fail_json", lambda self, **kw: (_ for _ in ()).throw(Done(True, kw)))
    monkeypatch.setattr(basic.AnsibleModule, "warn", lambda self, text: fake.__dict__.setdefault("warned", []).append(text))
    return fake


def run(check=False, diff=False, **args):
    params = dict({"deployment_id": 1, "api_token": TOKEN, "_ansible_check_mode": check, "_ansible_diff": diff}, **args)
    with patch_module_args(params):
        with pytest.raises(Done) as caught:
            mod.main()
    return caught.value.failed, caught.value.result


def exported():
    failed, result = run(state="exported")
    assert not failed
    return result["policy"]


def test_export_returns_the_document_and_changes_nothing(fake):
    failed, result = run(state="exported")
    assert not failed and result["changed"] is False
    assert result["policy"]["code"]["rulesets"] == ["p/comment", "p/default"]
    assert result["left_out"] == [{"bundle": "secrets", "reason": "product not enabled"}]
    # `skipped` and `failed` in a result mean something to Ansible itself and must not be used for data
    assert not {"skipped", "failed", "invocation"} & set(result)
    assert fake.writes == 0


def test_present_needs_a_policy(fake):
    failed, result = run()
    assert failed and "policy" in result["msg"] and fake.log == []


def test_unchanged_document(fake):
    failed, result = run(policy=exported(), check=True, diff=True)
    assert not failed and result["changed"] is False and result["msg"] == "The platform matches the policy document."
    assert result["diff"] == {"prepared": ""}


def test_check_mode_with_diff_shows_the_change_and_writes_nothing(fake):
    policy = exported()
    policy["code"]["rules"] = ["r.one"]
    policy["modes"] = {"block": {"rules": ["r.one"]}}
    failed, result = run(policy=policy, check=True, diff=True)
    assert not failed and result["changed"] is True and result["applied"] == []
    assert result["msg"] == "2 change(s) would be made (1 creates, 1 updates, 0 deletes)."
    assert result["diff"]["prepared"].startswith("code detection policy:\n  + rule r.one\ncomment/block policies:\n  + managed-mode-block-rules")
    assert fake.writes == 0 and "diff_text" not in result


def test_no_diff_key_without_diff_mode(fake):
    policy = exported()
    policy["code"]["rules"] = ["r.one"]
    failed, result = run(policy=policy, check=True)
    assert not failed and "diff" not in result and result["changes"]["code"]["rules_added"] == ["r.one"]


def test_apply_then_second_run(fake):
    policy = exported()
    policy["code"]["rules"] = ["r.one"]
    failed, result = run(policy=policy)
    assert not failed and result["changed"] is True and result["applied"] == ["code"]
    assert result["msg"] == "1 change(s) made (0 creates, 1 updates, 0 deletes)."
    assert fake.detection["code"]["rules"] == ["r.one"]
    failed, result = run(policy=policy)
    assert not failed and result["changed"] is False and fake.writes == 1


def test_invalid_document_fails_before_any_call(fake):
    failed, result = run(policy={"code": {"rulesets": [], "rules": ["a"], "disabled": ["a"]}, "extra": 1})
    assert failed and result["msg"].startswith("The policy document is not valid; nothing was sent to Semgrep.")
    assert len(result["input_errors"]) == 2 and fake.log == []


def test_validation_errors_from_the_api_fail_the_task(fake):
    policy = exported()
    policy["code"]["rules"] = ["no.such"]
    failed, result = run(policy=policy, check=True)
    assert failed and "UNKNOWN_REFERENCE" in result["msg"] and "value=no.such" in result["validation_errors"][0]


def test_guard_fails_the_task_and_still_shows_the_diff(fake):
    policy = exported()
    policy["policies"] = []
    failed, result = run(policy=policy, check=True, diff=True)
    assert failed and result["would_delete"] == ["default-block-malicious-dependencies"]
    assert "  - default-block-malicious-dependencies" in result["diff"]["prepared"]
    failed, result = run(policy=policy, allow_policy_removal=True)
    assert not failed and fake.policies == []


def test_product_not_enabled_and_skip_option(fake):
    policy = exported()
    policy["secrets"] = {"rulesets": []}
    failed, result = run(policy=policy)
    assert failed and "Semgrep Secrets is not switched on" in result["msg"]
    failed, result = run(policy=policy, skip_products_not_enabled=True)
    assert not failed and result["left_out"][0]["bundle"] == "secrets" and fake.warned


def test_version_conflict_fails_the_task(fake):
    policy = exported()
    policy["code"]["rules"] = ["r.one"]
    fake.change_after_read = "code"
    failed, result = run(policy=policy)
    assert failed and "Version conflict" in result["msg"] and fake.writes == 0


def test_token_is_sent_as_bearer_marked_no_log_and_never_returned(fake):
    policy = exported()
    policy["code"]["rules"] = ["r.one"]
    failed, result = run(policy=policy, diff=True)
    assert all(sent[3]["Authorization"] == "Bearer " + TOKEN for sent in fake.sent)
    assert TOKEN not in json.dumps(result)
    put = [sent for sent in fake.sent if sent[0] == "PUT"][0]
    assert put[3]["If-Match"] and put[3]["Content-Type"] == "application/json"
    spec = {}
    real = basic.AnsibleModule.__init__

    def spy(self, argument_spec=None, **kw):
        spec.update(argument_spec)
        real(self, argument_spec=argument_spec, **kw)

    basic.AnsibleModule.__init__ = spy
    try:
        run(state="exported")
    finally:
        basic.AnsibleModule.__init__ = real
    assert spec["api_token"]["no_log"] is True


def test_token_is_required_for_everything_but_validation(fake):
    for args in ({"state": "exported"}, {"policy": {"code": {"rulesets": []}}}, {"state": "in_sync", "policy": {"code": {"rulesets": []}}}):
        for token in (None, ""):
            with patch_module_args(dict({"deployment_id": 1}, **({"api_token": token} if token is not None else {}), **args)):
                with pytest.raises(Done) as caught:
                    mod.main()
            assert caught.value.failed and "api_token is required" in caught.value.result["msg"]
    assert fake.log == []


def test_validated_needs_no_token_and_makes_no_call(fake):
    good = {"code": {"rulesets": ["p/default"]}, "policies": []}
    with patch_module_args({"deployment_id": 1, "state": "validated", "policy": good}):
        with pytest.raises(Done) as caught:
            mod.main()
    assert caught.value.failed is False and caught.value.result["changed"] is False
    assert caught.value.result["sections"] == ["code", "policies"] and "was not contacted" in caught.value.result["msg"]
    with patch_module_args({"deployment_id": 1, "state": "validated", "policy": {"code": {"rulesets": [], "ruls": []}}}):
        with pytest.raises(Done) as caught:
            mod.main()
    assert caught.value.failed and "unknown key `ruls`" in caught.value.result["input_errors"][0]
    with patch_module_args({"deployment_id": 1, "state": "validated"}):
        with pytest.raises(Done) as caught:
            mod.main()
    assert caught.value.failed and "policy" in caught.value.result["msg"]
    assert fake.log == []


def test_in_sync_passes_or_fails_and_never_writes(fake):
    policy = exported()
    failed, result = run(state="in_sync", policy=policy)
    assert not failed and result["changed"] is False and result["msg"] == "In sync: the platform matches the policy document."
    policy["code"]["rules"] = ["r.one"]
    failed, result = run(state="in_sync", policy=policy, diff=True)   # not check mode: still must not write
    assert failed and result["msg"].startswith("Drift:") and result["difference"] == ["code detection policy:", "  + rule r.one"]
    assert result["diff"]["prepared"].endswith("+ rule r.one\n") and "diff_text" not in result
    assert fake.writes == 0 and fake.detection["code"]["rules"] == []


def test_wrong_token_and_unreachable_host(fake):
    failed, result = run(state="exported", api_token="wrong")
    assert failed and "refused the token (HTTP 401)" in result["msg"] and "wrong" not in result["msg"]
    fake.fail_with = (-1, {"error": "Connection refused"})
    failed, result = run(state="exported")
    assert failed and "Could not reach Semgrep" in result["msg"] and "Connection refused" in result["msg"]


def test_non_json_error_body(fake):
    fake.fail_with = (502, "<html>bad gateway</html>")
    failed, result = run(state="exported")
    assert failed and "HTTP 502" in result["msg"]


def test_token_comes_from_the_environment_when_not_given(fake, monkeypatch):
    monkeypatch.setenv("SEMGREP_API_TOKEN", TOKEN)
    with patch_module_args({"deployment_id": 1, "state": "exported"}):
        with pytest.raises(Done) as caught:
            mod.main()
    assert caught.value.failed is False
