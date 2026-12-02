# Semgrep policy as code, for Ansible

Run your Semgrep policies from a Git repository: which rules run, which are switched off, exceptions per project or project tag, and what a finding does on a pull or merge request. **Nobody has to log in to Semgrep to change a policy**, and every change is reviewed, previewed and recorded like any other code change.

This is an Ansible collection with one module on top of the Semgrep Policies V2 API. It needs only Ansible and the Python standard library, so it runs the same from a laptop, a CI pipeline, AWX or Tower.

Setup time: about 15 minutes from the command line, about 30 minutes for the full GitLab pipeline.

## What you get

| | |
|---|---|
| **Export** | Your current policies written as three YAML files. You start from what you have, not from a blank page. |
| **Validate** | A shape check of the files that needs no token and no network. Catches typos before review. |
| **Plan** | Ansible check mode asks Semgrep for a dry-run and prints the change rule by rule. Nothing is written. |
| **Apply** | Makes Semgrep match the files. A second run changes nothing. |
| **Drift check** | A read-only job that fails when someone changed a policy by hand in the Semgrep UI. |

Built-in protections:

- **Nothing is deleted by omission without being told to.** A comment/block policy that exists in Semgrep and is missing from the files stops the run.
- **No silent overwrite.** If a policy changes in Semgrep while a run is in progress, the run fails instead of overwriting it.
- **Mistakes Semgrep would accept silently are refused**, for example a misspelt key or a rule that is both enabled and disabled.
- **Errors come with the offending values**, all at once.

## Package contents

| Path | What it is |
|---|---|
| `ansible_collections/semgrep/policy_as_code/` | The collection. Its [README](ansible_collections/semgrep/policy_as_code/README.md) is the full reference: file format, options, behaviour, known limits. |
| `examples/policies/` | A commented policy repository: `detection-code.yaml`, `remediation.yaml`. |
| `examples/gitlab/` | A ready GitLab pipeline: validate and plan on merge requests, apply on the default branch, nightly drift check. |
| `examples/policy.yml` | The same policies in a single file, if you prefer one. |
| `tests/` | Unit tests, an in-memory Semgrep they run against, and a mutation sweep. |

## Prerequisites

- **ansible-core 2.15 or newer.** No other Python package is needed.
- **A Semgrep deployment on Unified Policies.** The Policies V2 API is then available.
- **A Semgrep API token with the Web API scope**, created by an organisation admin under Settings > Tokens. A scan token (the one used by `semgrep ci`) does not work.
- **Your numeric deployment id**, shown under Settings > Deployment. It is a number, not the organisation's name.

## Quick start

```sh
git clone https://github.com/mehdi-semgrep/semgrep-policy-as-code-ansible.git
cd semgrep-policy-as-code-ansible

export ANSIBLE_COLLECTIONS_PATH=$PWD          # the repository root is a valid collections path
export SEMGREP_API_TOKEN=...                  # Web API scope; never put it in a file
ID=<your numeric deployment id>
```

**1. Export what you have.**

```sh
ansible-playbook semgrep.policy_as_code.export -e semgrep_deployment_id=$ID -e policy_dir=$PWD/policies
```

You now have `policies/detection-code.yaml`, `policies/remediation.yaml` and, if you use Semgrep Secrets, `policies/detection-secrets.yaml`.

**2. Check that nothing would change.** This proves the files describe your deployment.

```sh
ansible-playbook semgrep.policy_as_code.apply -e semgrep_deployment_id=$ID -e policy_dir=$PWD/policies --check --diff
# The platform matches the policy document.
```

**3. Edit a file and look at the plan.** For example add a ruleset to `detection-code.yaml`, then run the same command again:

```
code detection policy:
  + ruleset p/owasp-top-ten
changed: [localhost]
...
"msg": "1 change(s) would be made (0 creates, 1 updates, 0 deletes)."
```

**4. Apply.** The same command without `--check`.

```sh
ansible-playbook semgrep.policy_as_code.apply -e semgrep_deployment_id=$ID -e policy_dir=$PWD/policies --diff
```

A policy change takes up to about five minutes to reach scans.

### Installing the collection instead of cloning

```sh
ansible-galaxy collection install \
  "git+https://github.com/mehdi-semgrep/semgrep-policy-as-code-ansible.git#/ansible_collections/semgrep/policy_as_code"
```

Or copy `ansible_collections/semgrep/policy_as_code/` into `collections/ansible_collections/semgrep/policy_as_code/` next to your playbook, which is what the GitLab example does. The collection is not published on Ansible Galaxy.

## The policy files in one minute

```yaml
# detection-code.yaml: what runs
rulesets: [p/default, p/owasp-top-ten]
rules:                                  # single rules on top of the rulesets
  - python.lang.security.audit.eval-detected.eval-detected
disabled:                               # rules from the rulesets, switched off everywhere
  - python.lang.security.audit.exec-detected.exec-detected
exceptions:                             # per project or per project tag
  - tag: legacy
    action: exclude
    rulesets: [p/owasp-top-ten]
```

```yaml
# remediation.yaml: what a finding does on a pull or merge request
policies:
  - name: Block critical findings
    slug: block-critical                # identity of the policy; keep it when renaming
    active: true
    conditions:
      - type: severity
        values: [critical]
    actions: [block, comment]
```

- A file that is present is managed **as a whole**: what it does not list is removed on apply. A file that is absent leaves that part of Semgrep alone.
- **Always start `remediation.yaml` from the export.** It contains the default policies Semgrep created for you; a file written from scratch would ask to delete them, and the run would stop.
- An optional `modes:` section in `remediation.yaml` gives a per-rule shorthand (monitor, comment, block) for teams that prefer it.

The [collection README](ansible_collections/semgrep/policy_as_code/README.md) has the full format.

## GitLab pipeline

Copy `examples/gitlab/` and the collection into a project of your own:

```
.gitlab-ci.yml  playbook.yml  settings.yml  requirements.txt
policies/detection-code.yaml  policies/detection-secrets.yaml  policies/remediation.yaml
collections/ansible_collections/semgrep/policy_as_code/...
```

1. Set `semgrep_deployment_id` in `settings.yml`.
2. Add `SEMGREP_API_TOKEN` under Settings > CI/CD > Variables, **masked** and **protected**.
3. Protect the branch pattern that policy changes come from; the example assumes `policy/*`. GitLab gives a protected variable only to pipelines on protected branches. From any other branch the `validate` job still runs, and the `check` job fails with a message saying why.
4. Create the files in `policies/` with the export playbook (Quick start, step 1) and commit them.
5. Add a nightly pipeline schedule on the default branch (Build > Pipeline schedules).

| When | Job | What it does | Token | Writes |
|---|---|---|---|---|
| Merge request | `validate` | Shape of the files | no | never |
| Merge request | `check` | Dry-run; prints the change | yes | never |
| Default branch | `apply` | Makes Semgrep match the files | yes | yes |
| Schedule | `drift` | Fails when Semgrep no longer matches the files | yes | never |

The image is pinned by digest and the Python packages by hash.

The same four steps work in any CI system: they are one playbook called with a different `semgrep_policy_state` (`validated`, `present` with or without `--check`, `in_sync`).

## AWX and Tower

Use `examples/gitlab/playbook.yml` as the job template's playbook and define `semgrep_api_token` from Ansible Vault or a custom credential instead of the environment variable. Run the template in check mode for the plan and in run mode for the apply. The module marks the token `no_log`.

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `api_token is required for state=...` | No token reached the module | Set `SEMGREP_API_TOKEN` or the `api_token` option. Only `state: validated` works without one |
| `SEMGREP_API_TOKEN is not available to this run` (GitLab) | The variable is protected and the branch is not | Protect the source branch pattern, or accept that only `validate` runs there |
| `Semgrep refused the request (HTTP 403)` | The token is wrong, has no Web API scope, or belongs to another organisation | Create a token with the **Web API** scope in the right organisation |
| `Not found (HTTP 404) ... Check the deployment id` | The deployment id is wrong | Use the numeric id from Settings > Deployment |
| `This deployment is not on unified policies` | The organisation still uses the previous policy model | Migrate under Rules & Policies > Policies, then export |
| `Semgrep Secrets is not switched on` | There is a `detection-secrets.yaml` but the product is off | Delete the file, or set `skip_products_not_enabled: true` |
| `The API reports validation errors ... UNKNOWN_REFERENCE [rule ...]` | A rule, ruleset, project or tag in the files does not exist in Semgrep | Fix the name. Projects and tags must exist before a policy names them |
| `Stopped: 1 comment/block policy is on the platform but not in the policy document` | Applying would delete a policy you did not list | Add it to `remediation.yaml` (the export has it), or run once with `allow_policy_removal: true` |
| `Version conflict on the ...` | Someone changed that policy in Semgrep during the run | Look at what changed (export again), then re-run |
| `Version check refused ... IF_MATCH_REQUIRED` | A proxy removed the `If-Match` header | Let the header through |
| `Drift: the platform differs from the policy document` | A policy was changed by hand in Semgrep, or the files are ahead of an apply | Either bring the files in line with an export, or apply |
| `The policy document is not valid ... unknown key` | A typo in a file | Fix the key; the message lists the allowed ones |
| A failed task does not show the difference | Ansible prints no diff for a failed task | Set `ANSIBLE_CALLBACK_RESULT_FORMAT=yaml` and read `difference` |
| A change is applied but a scan ignores it | Policies take up to about five minutes to reach scans | Wait, then scan again |

## Design notes and limits

- **Where this was tested.** From the command line and in GitLab.com pipelines against live Semgrep deployments, including real merge request scans for block, comment, monitor, a hand-written policy and a project exception. Not tested: AWX and Tower, and a Semgrep Secrets policy with content.
- **Custom rules cannot be deleted through a public API.** The files can stop a custom rule from running; deleting it from your organisation's registry is done in the Semgrep Editor.
- **Renaming a rule drops its exceptions** unless the files are updated with the new name. The old name becomes an unknown reference and the run fails, which is the signal to update them.
- **The baseline rules of Semgrep Secrets cannot be listed**, so the export does not show them.
- **Supply Chain has no detection file.** Comment/block policies can still target it with a `product` condition.
- **The three parts are written one after the other** (Code, Secrets, comment/block). Each write is atomic; the set is not. If the last one fails, the message says which were already written.
- **No automatic retry** on network errors or rate limits. Run again; a run that has nothing to change writes nothing.
- **Semgrep's comment on a merge request is posted by the account behind your source code manager connection.** Use a service account for that connection.

## Security checklist

- [ ] The Semgrep token has the Web API scope, is dedicated to this integration, and lives in Ansible Vault or a masked and protected CI/CD variable. It is in no file of the repository.
- [ ] The Web API scope can write. Everyone who can run a pipeline that receives the token can change policies: limit who may push to the protected branches.
- [ ] The default branch is protected and merges need a review, because a merge applies.
- [ ] `allow_policy_removal: true` is set only in the merge request that removes a policy, and reviewed there.
- [ ] The pipeline image stays pinned by digest and the packages by hash when you update them.
- [ ] The token is rotated like any other credential.
- [ ] The connection between Semgrep and your source code manager uses a service account.

## Development

```sh
uv sync
uv run pytest                           # 165 tests, no network
uv run python tests/mutation_sweep.py   # 70 deliberate breaks; every one must be caught
cd ansible_collections/semgrep/policy_as_code && ansible-test sanity --venv
```

The tests run against `tests/fake.py`, an in-memory Semgrep that reproduces what the real API was seen to do: validation errors inside a successful answer, deletion by omission, unknown keys ignored, version checks on writes. When the API is seen to behave differently, change the fake first.

## Licence

MIT, see [LICENSE](LICENSE). The reconcile logic is ported from Semgrep's public reference implementation, [`semgrep/semgrep-policies-gitops`](https://github.com/semgrep/semgrep-policies-gitops) (MIT).
