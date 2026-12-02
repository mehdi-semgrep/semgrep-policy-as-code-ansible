# -*- coding: utf-8 -*-
# MIT License

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: policy_files
short_description: Read a policy repository's three files into one policy document
version_added: "0.2.0"
description:
  - Reads C(detection-code.yaml), C(detection-secrets.yaml) and C(remediation.yaml) from a directory and returns the
    single document that M(semgrep.policy_as_code.semgrep_policy) takes as O(semgrep.policy_as_code.semgrep_policy#module:policy).
  - C(detection-code.yaml) and C(detection-secrets.yaml) hold C(rulesets), C(rules), C(disabled) and C(exceptions).
    C(remediation.yaml) holds C(policies) and, optionally, C(modes).
  - A file that is absent leaves that part unmanaged. An empty file is an error.
options:
  _terms:
    description: Directory that holds the files. A relative path is taken from the playbook's directory.
    required: true
author:
  - Semgrep solutions engineering
"""

EXAMPLES = r"""
- name: Semgrep policies match the files in policies/
  semgrep.policy_as_code.semgrep_policy:
    deployment_id: "{{ semgrep_deployment_id }}"
    api_token: "{{ semgrep_api_token }}"
    policy: "{{ lookup('semgrep.policy_as_code.policy_files', 'policies') }}"
"""

RETURN = r"""
_raw:
  description: One policy document per directory.
  type: list
  elements: dict
"""

import os

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        documents = []
        for term in terms:
            directory = self._loader.path_dwim(term)
            if not os.path.isdir(directory):
                raise AnsibleError("policy_files: %s is not a directory" % directory)
            files = {}
            for name, _section in core.FILES:
                path = os.path.join(directory, name)
                if os.path.exists(path):
                    files[name] = self._loader.load_from_file(path)
            try:
                documents.append(core.join_documents(files))
            except core.InputError as err:
                raise AnsibleError("policy_files: %s: %s" % (directory, " | ".join(err.errors)))
        return documents
