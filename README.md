# Semgrep policy as code, for Ansible

An Ansible collection that manages Semgrep detection and comment/block policies from a YAML file, so the rules of an organisation can be run without logging in to the platform.

- The collection is in `ansible_collections/semgrep/policy_as_code/`. Its [README](ansible_collections/semgrep/policy_as_code/README.md) is the user guide: file format, options, behaviour, known limits.
- `examples/policy.yml` is a commented policy file.
- `examples/gitlab/` is a ready pipeline: a merge request shows what would change (check mode), the default branch applies it.

## Layout

```
ansible_collections/semgrep/policy_as_code/
  plugins/modules/semgrep_policy.py        the module: arguments, HTTP through Ansible's helper, results
  plugins/module_utils/policy_core.py      all the logic, standard library only
  playbooks/export.yml, apply.yml          ready-made playbooks
examples/                                  policy file and GitLab pipeline
tests/                                     unit tests, the in-memory Semgrep, the mutation sweep
```

The repository root is a valid collections path, so nothing has to be installed to try it:

```sh
export ANSIBLE_COLLECTIONS_PATH=$PWD
export SEMGREP_API_TOKEN=...            # Web API scope; never put it in a file here
ansible-playbook semgrep.policy_as_code.export -e semgrep_deployment_id=<id> -e policy_file=$PWD/policy.yml
ansible-playbook semgrep.policy_as_code.apply  -e semgrep_deployment_id=<id> -e policy_file=$PWD/policy.yml --check --diff
```

To ship it, build and install the collection (`ansible-galaxy collection build ansible_collections/semgrep/policy_as_code`, then `ansible-galaxy collection install <tarball>`), or copy the collection directory into `collections/ansible_collections/semgrep/policy_as_code/` next to the playbook, as the GitLab example does.

## GitLab pipeline

Copy `examples/gitlab/` and the collection into a project:

```
.gitlab-ci.yml  playbook.yml  settings.yml  requirements.txt  policy.yml
collections/ansible_collections/semgrep/policy_as_code/...
```

1. Set `semgrep_deployment_id` in `settings.yml`.
2. Add `SEMGREP_API_TOKEN` under Settings > CI/CD > Variables, **masked** and **protected**.
3. Protect the branch pattern that policy changes come from (the example uses `policy/*`). A protected variable is only given to pipelines on protected branches; a merge request from any other branch fails at the first task with a message saying so.
4. Create `policy.yml` with the export playbook.

The image is pinned by digest and the Python packages by hash (`requirements.txt` is exported from `uv.lock`: `uv export --only-group ci --format requirements-txt --no-header -o examples/gitlab/requirements.txt`).

Under AWX or Tower, use the same playbook and define `semgrep_api_token` from Ansible Vault or a credential instead of the environment variable.

## Development

```sh
uv sync
uv run pytest                           # 137 tests, no network
uv run python tests/mutation_sweep.py   # 56 deliberate breaks; every one must be caught
```

The tests run against `tests/fake.py`, an in-memory Semgrep that reproduces what the real API was seen to do: validation errors inside a successful answer, deletion by omission, unknown keys ignored, version checks on writes. When the API's behaviour is observed to differ, change the fake first.

## Licence

MIT. The reconcile logic is ported from `semgrep/semgrep-policies-gitops` (MIT, Copyright (c) 2026 Semgrep, Inc.).
