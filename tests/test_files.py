"""The three-file layout of a policy repository: detection-code.yaml, detection-secrets.yaml, remediation.yaml."""
import pytest
from ansible.errors import AnsibleError
from ansible.parsing.dataloader import DataLoader

from ansible_collections.semgrep.policy_as_code.plugins.filter.policy_files import FilterModule
from ansible_collections.semgrep.policy_as_code.plugins.lookup.policy_files import LookupModule
from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core
from test_validate import GOOD

SECRETS = {"rulesets": [], "disabled": ["s.secret-one"]}


def test_split_gives_one_file_per_part_and_none_for_absent_parts():
    doc = dict(GOOD, secrets=SECRETS)
    files = core.split_document(doc)
    assert list(files) == ["detection-code.yaml", "detection-secrets.yaml", "remediation.yaml"]
    assert files["detection-code.yaml"] == GOOD["code"] and files["detection-secrets.yaml"] == SECRETS
    assert files["remediation.yaml"] == {"modes": GOOD["modes"], "policies": GOOD["policies"]}
    assert list(core.split_document({"code": {"rulesets": []}})) == ["detection-code.yaml"]
    assert list(core.split_document({"policies": []})) == ["remediation.yaml"]  # an empty list is still managed


def test_join_is_the_inverse_of_split():
    doc = dict(GOOD, secrets=SECRETS)
    assert core.join_documents(core.split_document(doc)) == doc
    assert core.join_documents({"remediation.yaml": {"policies": []}}) == {"policies": []}


@pytest.mark.parametrize("files,message", [
    ({}, "no policy file found"),
    ({"policy.yml": {}}, "policy.yml is not a policy file"),
    ({"detection-code.yaml": None}, "detection-code.yaml is empty"),
    ({"remediation.yaml": ["x"]}, "remediation.yaml must be a mapping"),
    ({"remediation.yaml": {"policies": [], "code": {"rulesets": []}}}, "remediation.yaml: unknown key `code` (allowed: modes, policies)"),
])
def test_join_refuses(files, message):
    with pytest.raises(core.InputError) as caught:
        core.join_documents(files)
    assert message in " | ".join(caught.value.errors)


def test_a_detection_file_in_the_single_document_shape_is_caught_by_validation():
    doc = core.join_documents({"detection-code.yaml": {"code": {"rulesets": []}}})
    assert "code: unknown key `code`" in " | ".join(core.validate(doc))


def lookup(directory):
    return LookupModule(loader=DataLoader()).run([str(directory)])


def test_lookup_reads_the_files_that_exist(tmp_path):
    (tmp_path / "detection-code.yaml").write_text("rulesets: [p/default]\ndisabled:\n  - r.two\n")
    (tmp_path / "remediation.yaml").write_text("modes:\n  comment:\n    rulesets: [p/default]\npolicies: []\n")
    (tmp_path / "notes.txt").write_text("ignored")
    assert lookup(tmp_path) == [{"code": {"rulesets": ["p/default"], "disabled": ["r.two"]},
                                 "modes": {"comment": {"rulesets": ["p/default"]}}, "policies": []}]
    assert core.validate(lookup(tmp_path)[0]) == []


@pytest.mark.parametrize("name,text,message", [
    (None, None, "no policy file found"),
    ("detection-secrets.yaml", "", "detection-secrets.yaml is empty"),
    ("remediation.yaml", "rules: []\n", "remediation.yaml: unknown key `rules`"),
])
def test_lookup_errors(tmp_path, name, text, message):
    if name:
        (tmp_path / name).write_text(text)
    with pytest.raises(AnsibleError) as caught:
        lookup(tmp_path)
    assert message in str(caught.value)


def test_lookup_needs_a_directory(tmp_path):
    with pytest.raises(AnsibleError) as caught:
        lookup(tmp_path / "missing")
    assert "is not a directory" in str(caught.value)


def test_filter_splits_and_refuses_non_documents():
    split = FilterModule().filters()["policy_files"]
    assert list(split({"code": {"rulesets": []}, "policies": []})) == ["detection-code.yaml", "remediation.yaml"]
    with pytest.raises(Exception) as caught:
        split(["x"])
    assert "must be a policy document" in str(caught.value)
