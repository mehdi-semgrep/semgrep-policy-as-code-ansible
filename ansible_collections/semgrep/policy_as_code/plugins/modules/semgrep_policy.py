#!/usr/bin/python
# -*- coding: utf-8 -*-
# MIT License

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: semgrep_policy
short_description: Manage Semgrep detection and comment/block policies from a document
version_added: "0.1.0"
description:
  - Makes a Semgrep deployment's policies match a desired-state document, or exports the current state as such a document.
  - Covers which rulesets and rules run (per product), which are disabled, exceptions per project or project tag,
    and the comment/block policies with their conditions. A C(modes) section offers monitor, comment and block per
    rule or ruleset; the module turns it into comment/block policies.
  - In check mode the module asks the API for a dry-run and writes nothing. C(changed) is true only when the API
    reports creates, updates or deletes.
  - Uses the Policies V2 API. Only the Python standard library and Ansible's own HTTP helper are needed.
options:
  deployment_id:
    description: Numeric id of the Semgrep deployment.
    type: int
    required: true
  api_token:
    description:
      - Semgrep API token with the Web API scope. Keep it in Ansible Vault or in a protected CI variable.
      - Falls back to the C(SEMGREP_API_TOKEN) environment variable.
    type: str
    required: true
  state:
    description:
      - C(present) makes the platform match O(policy).
      - C(exported) reads the platform and returns it as RV(policy); nothing is changed.
    type: str
    choices: [present, exported]
    default: present
  policy:
    description:
      - The desired state. Required when O(state=present).
      - Top-level keys are C(code) and C(secrets) (detection, each with C(rulesets), C(rules), C(disabled), C(exceptions)),
        C(modes) (C(monitor), C(comment), C(block), each with C(rulesets) and C(rules)) and C(policies) (comment/block policies).
      - A top-level key that is absent is not managed. A key that is present is managed as a whole.
      - Unknown keys are refused. See the collection README for the full format.
    type: dict
  allow_policy_removal:
    description:
      - Comment/block policies that exist on the platform and are missing from O(policy) stop the run, because applying
        would delete them. Set this to true to let them be deleted.
      - Policies generated from C(modes) are always kept in line with C(modes) and are not covered by this guard.
    type: bool
    default: false
  skip_products_not_enabled:
    description:
      - When O(policy) has a section for a product that is not switched on, fail (the default) or skip that section with a warning.
    type: bool
    default: false
  verify:
    description: After each write, ask the API for a dry-run of the same document and fail if a difference remains.
    type: bool
    default: true
  api_url:
    description: Base address of Semgrep.
    type: str
    default: https://semgrep.dev
  timeout:
    description: Seconds to wait for each API call.
    type: int
    default: 60
  validate_certs:
    description: Check the server certificate.
    type: bool
    default: true
attributes:
  check_mode:
    support: full
    description: Uses the API's dry-run.
  diff_mode:
    support: full
    description: Rule-by-rule and policy-by-policy difference, computed from the dry-run answer.
notes:
  - Writes carry C(If-Match) with the version read at the start of the run. A version conflict fails the task; it is not retried.
  - Validation errors arrive from the API inside a successful answer; the module fails the task when there are any.
  - Custom rules cannot be deleted through a public API. Renaming a rule drops its exceptions unless the document is
    rewritten with the new name. The baseline rules of Semgrep Secrets cannot be listed.
author:
  - Semgrep solutions engineering
"""

EXAMPLES = r"""
- name: Show what would change (use with --check --diff)
  semgrep.policy_as_code.semgrep_policy:
    deployment_id: "{{ semgrep_deployment_id }}"
    api_token: "{{ semgrep_api_token }}"
    policy: "{{ lookup('ansible.builtin.file', 'policy.yml') | from_yaml }}"

- name: Export the current state
  semgrep.policy_as_code.semgrep_policy:
    deployment_id: "{{ semgrep_deployment_id }}"
    api_token: "{{ semgrep_api_token }}"
    state: exported
  register: current

- name: Apply and allow comment/block policies missing from the document to be deleted
  semgrep.policy_as_code.semgrep_policy:
    deployment_id: "{{ semgrep_deployment_id }}"
    api_token: "{{ semgrep_api_token }}"
    policy: "{{ semgrep_policy }}"
    allow_policy_removal: true
"""

RETURN = r"""
changes:
  description: What the API's dry-run reported, per managed section, already split per rule and per policy.
  returned: when state is present
  type: dict
counts:
  description: Number of creates, updates and deletes reported by the dry-run.
  returned: when state is present
  type: dict
applied:
  description: Sections written in this run. Empty in check mode and when nothing differs.
  returned: when state is present
  type: list
  elements: str
left_out:
  description: Sections left out, with the reason.
  returned: always
  type: list
  elements: dict
state_versions:
  description: Version of each section as read, and as written when it was written.
  returned: always
  type: dict
policy:
  description: The platform's state as a desired-state document.
  returned: when state is exported
  type: dict
validation_errors:
  description: Errors reported by the API for the document.
  returned: on failure, when the API reported any
  type: list
  elements: str
"""

import json

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.urls import fetch_url

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core

USER_AGENT = "semgrep-policy-as-code-ansible/0.1.0"


def make_transport(module):
    base = module.params["api_url"].rstrip("/")
    token = module.params["api_token"]

    def transport(method, path, body, headers):
        send = {"Authorization": "Bearer " + token, "Accept": "application/json", "User-Agent": USER_AGENT}
        send.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body)
            send["Content-Type"] = "application/json"
        response, info = fetch_url(module, base + path, data=data, headers=send, method=method,
                                   timeout=module.params["timeout"])
        status = int(info.get("status", -1))
        raw = info.get("body")
        if raw is None and response is not None:
            try:
                raw = response.read()
            except Exception:  # an error answer whose body was already consumed
                raw = b""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        if status <= 0:
            return status, {"error": info.get("msg", "no answer")}
        try:
            return status, json.loads(raw) if raw else {}
        except ValueError:
            return status, {"error": (raw or "")[:400]}

    return transport


def main():
    module = AnsibleModule(
        argument_spec=dict(
            deployment_id=dict(type="int", required=True),
            api_token=dict(type="str", required=True, no_log=True, fallback=(env_fallback, ["SEMGREP_API_TOKEN"])),
            state=dict(type="str", choices=["present", "exported"], default="present"),
            policy=dict(type="dict"),
            allow_policy_removal=dict(type="bool", default=False),
            skip_products_not_enabled=dict(type="bool", default=False),
            verify=dict(type="bool", default=True),
            api_url=dict(type="str", default="https://semgrep.dev"),
            timeout=dict(type="int", default=60),
            validate_certs=dict(type="bool", default=True),
        ),
        required_if=[("state", "present", ["policy"])],
        supports_check_mode=True,
    )
    client = core.Client(make_transport(module), module.params["deployment_id"])
    try:
        if module.params["state"] == "exported":
            result = core.export(client)
            for warning in result.pop("warnings"):
                module.warn(warning)
            module.exit_json(msg="Exported the current state.", **result)
        result = core.reconcile(
            client, module.params["policy"], check_mode=module.check_mode,
            allow_policy_removal=module.params["allow_policy_removal"],
            skip_products_not_enabled=module.params["skip_products_not_enabled"],
            verify=module.params["verify"],
        )
    except core.InputError as err:
        module.fail_json(msg="The policy document is not valid; nothing was sent to Semgrep. " + " | ".join(err.errors),
                         input_errors=err.errors)
    except core.Stop as err:
        details = dict(err.details)
        text = details.pop("diff_text", "")
        if text and module._diff:
            details["diff"] = {"prepared": text}
        module.fail_json(msg=err.msg, **details)
    except core.ApiError as err:
        module.fail_json(msg=core.explain(err), status=err.status, code=err.code)

    for warning in result.pop("warnings"):
        module.warn(warning)
    text = result.pop("diff_text")
    if module._diff:
        result["diff"] = {"prepared": text}
    total = sum(result["counts"].values())
    if not result["changed"]:
        result["msg"] = "The platform matches the policy document."
    elif module.check_mode:
        result["msg"] = "%d change(s) would be made (%s)." % (total, _counts(result["counts"]))
    else:
        result["msg"] = "%d change(s) made (%s)." % (total, _counts(result["counts"]))
    module.exit_json(**result)


def _counts(counts):
    return ", ".join("%d %s" % (counts[verb], verb) for verb in ("creates", "updates", "deletes"))


if __name__ == "__main__":
    main()
