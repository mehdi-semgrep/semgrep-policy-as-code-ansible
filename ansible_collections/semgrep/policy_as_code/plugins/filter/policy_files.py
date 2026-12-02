# -*- coding: utf-8 -*-
# MIT License

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: policy_files
short_description: Split a policy document into the three files of a policy repository
version_added: "0.2.0"
description:
  - Turns a policy document, for example the C(policy) returned by M(semgrep.policy_as_code.semgrep_policy) with
    C(state=exported), into a mapping of file name to content for C(detection-code.yaml), C(detection-secrets.yaml)
    and C(remediation.yaml). A part the document does not have gives no file.
options:
  _input:
    description: The policy document.
    type: dict
    required: true
author:
  - Semgrep solutions engineering
"""

EXAMPLES = r"""
- name: Write one file per part
  ansible.builtin.copy:
    dest: "policies/{{ item.key }}"
    content: "{{ item.value | to_nice_yaml(indent=2, sort_keys=false) }}"
  loop: "{{ exported.policy | semgrep.policy_as_code.policy_files | dict2items }}"
"""

RETURN = r"""
_value:
  description: File name to content.
  type: dict
"""

from ansible.errors import AnsibleFilterError

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core


def policy_files(document):
    if not isinstance(document, dict):
        raise AnsibleFilterError("policy_files: the input must be a policy document (a mapping)")
    return core.split_document(document)


class FilterModule(object):
    def filters(self):
        return {"policy_files": policy_files}
