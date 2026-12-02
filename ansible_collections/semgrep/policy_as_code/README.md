# semgrep.policy_as_code

Manage Semgrep policies from a file: which rules run, which are switched off, exceptions per project or project tag, and what a finding does on a merge request (nothing, a comment, or a comment and a failed check).

One module, `semgrep.policy_as_code.semgrep_policy`, on top of the Semgrep Policies V2 API, plus a lookup and a filter for the three files of a policy repository. It needs only Ansible and the Python standard library, so it runs the same from the command line, AWX or Tower.

- **Check mode** asks the API for a dry-run and writes nothing. `changed` is true only when the API reports something to create, update or delete.
- **Diff mode** shows the change rule by rule and policy by policy.
- **A drift check** (`state: in_sync`) never writes and fails when the platform no longer matches the files.
- **A shape check** (`state: validated`) needs no token and no network.
- **Nothing is deleted by omission without being told to** (see [Removing a comment/block policy](#removing-a-commentblock-policy)).
- **A change made on the platform during a run is a failure, not a silent overwrite.**

## What you need

- ansible-core 2.15 or newer.
- A Semgrep deployment on unified policies (the Policies V2 API is then available).
- A Semgrep API token with the **Web API** scope, created by an org admin under Settings > Tokens. Keep it in Ansible Vault or in a masked, protected CI/CD variable. The module marks it `no_log`. It is read from the `api_token` option, or from the environment variable `SEMGREP_API_TOKEN` when the option is not set.
- The numeric deployment id (Settings > Deployment).

## Start from what you have

```sh
ansible-playbook semgrep.policy_as_code.export -e semgrep_deployment_id=<id> -e policy_dir=$PWD/policies
```

This writes the platform's current state as the three files of a policy repository: `detection-code.yaml`, `detection-secrets.yaml` (when Semgrep Secrets is on) and `remediation.yaml`. Applying them straight away changes nothing. Never write `remediation.yaml` from scratch: a write replaces the whole list, including the default policies Semgrep created.

`-e policy_file=$PWD/policy.yml` instead of `policy_dir` gives everything in one file.

## See a change, then make it

```sh
ansible-playbook semgrep.policy_as_code.apply -e semgrep_deployment_id=<id> -e policy_dir=$PWD/policies --check --diff
ansible-playbook semgrep.policy_as_code.apply -e semgrep_deployment_id=<id> -e policy_dir=$PWD/policies --diff
```

The four steps of a policy pipeline map to the module like this:

| Step | How | Token | Writes |
|---|---|---|---|
| Validate on a pull request | `state: validated` | no | never |
| Plan on a pull request | `state: present` with `--check --diff` | yes | never |
| Apply on merge | `state: present` | yes | yes |
| Nightly drift check | `state: in_sync` | yes | never, fails on any difference |

With the ready-made playbook: `-e semgrep_policy_state=validated` or `-e semgrep_policy_state=in_sync`.

Or in your own playbook:

```yaml
- name: Semgrep policies match policy.yml
  semgrep.policy_as_code.semgrep_policy:
    deployment_id: "{{ semgrep_deployment_id }}"
    api_token: "{{ semgrep_api_token }}"          # from Ansible Vault
    policy: "{{ lookup('semgrep.policy_as_code.policy_files', 'policies') }}"   # the three files
    # or one file: "{{ lookup('ansible.builtin.file', 'policy.yml') | from_yaml }}"
```

Example output with `--check --diff`:

```
code detection policy:
  + rule python.lang.security.audit.eval-detected.eval-detected
  - disabled: python.lang.security.audit.exec-detected.exec-detected
  + exception: exclude rule `python.flask.security.audit.debug-enabled.debug-enabled` on project `group/lib1`
comment/block policies:
  + managed-mode-block-rules "Managed mode: block (rules)": block, comment when rule is any of [python.flask...debug-enabled]
```

## The policy files

| File | Holds | In the one-file form |
|---|---|---|
| `detection-code.yaml` | `rulesets`, `rules`, `disabled`, `exceptions` for Semgrep Code | the `code` section |
| `detection-secrets.yaml` | the same for Semgrep Secrets | the `secrets` section |
| `remediation.yaml` | `policies` and, optionally, `modes` | the `policies` and `modes` sections |

A file that is present is managed **as a whole**: what it does not list is removed on apply. A file that is absent leaves that part alone; it is not even read. An empty file is an error. The same goes for the sections of the one-file form, shown here:

```yaml
code:                         # Semgrep Code: what runs
  rulesets: [p/default, p/owasp-top-ten]
  rules:                      # single rules that run on top of the rulesets
    - python.lang.security.audit.eval-detected.eval-detected
  disabled:                   # rules from the rulesets that are switched off everywhere
    - python.lang.security.audit.exec-detected.exec-detected
  exceptions:                 # per project or per project tag
    - tag: legacy
      action: exclude         # exclude: do not run there. include: run there even if disabled.
      rulesets: [p/owasp-top-ten]
    - project: group/payments
      action: include
      rules: [python.lang.security.audit.exec-detected.exec-detected]

secrets:                      # Semgrep Secrets, same shape. Leave out when the product is off.
  rulesets: []

modes:                        # what a finding does on a merge request
  comment:                    # leaves a comment
    rulesets: [p/owasp-top-ten]
  block:                      # leaves a comment and fails the check
    rules: [python.lang.security.audit.eval-detected.eval-detected]
  monitor:                    # nothing on the merge request: the default for everything that runs
    rules: []                 # list a rule here to keep it quiet although its ruleset comments or blocks

policies:                     # comment/block policies written out in full
  - name: Block critical findings on the main branch
    slug: block-critical-on-main      # identity of the policy; keep it when renaming
    active: true
    match: all                        # all conditions must hold (default), or `any`
    conditions:
      - type: severity
        values: [critical]
      - type: primary_ref
        values: ["true"]
        mode: any                     # any (default) or none
    actions: [block, comment]         # or {type: jira, config: {...}} for actions with settings
```

| Section | Meaning |
|---|---|
| `code`, `secrets` | Detection policy of the product. `rulesets` is required (write `rulesets: []` to run none on purpose). |
| `modes` | Optional shorthand: monitor, comment, block per ruleset or rule. The module turns it into comment/block policies whose slug starts with `managed-mode-`. A rule's own mode wins over the mode of its ruleset. |
| `policies` | Comment/block policies with any condition the API offers (severity, project, project tag, branch, product and so on; `GET .../vocab` lists them). They apply in addition to `modes`. |

`modes` is a convenience for teams that think rule by rule. Unified Policies itself works on conditions, and policies on severity, confidence or project tag under `policies` usually need far fewer entries. `modes` only says what the generated policies do. A finding of a rule in `monitor` can still get a comment from a policy you wrote under `policies` (for example one on severity).

Condition values are strings; quote `"true"` and `"false"`.

## What the module checks before calling Semgrep

The API accepts some mistakes without a word, so the module refuses them itself and makes no call:

- a key it does not know, at any level (the API ignores unknown keys, so a typo would silently do nothing);
- a rule that is in `rules` and in `disabled` at once;
- an exception without exactly one of `project` or `tag`, without `action: include` or `exclude`, or naming no rule and no ruleset;
- two exceptions for the same rule on the same project or tag;
- a detection section without `rulesets`;
- a name listed twice, or under two modes;
- a mode for a ruleset that no detection section runs, or for a disabled rule;
- `block` without `comment`, a policy without a name, conditions or actions, two policies with the same slug, a slug starting with `managed-mode-`.

Everything found is reported in one go.

## What Semgrep checks

Rules, rulesets, projects and tags must exist. The API reports unknown ones inside a successful answer; the module fails the task and gives the API's message with the offending values. Nothing is written when any section has an error.

Projects and tags must exist before a policy names them.

## Removing a comment/block policy

A write replaces the whole list of comment/block policies. If the file lacks a policy that exists on the platform, the run **stops** and names it, in check mode as well:

```
Stopped: 1 comment/block policy is on the platform but not in the policy document, and applying would delete it: ...
```

Either add it to the file (the export gives its definition) or run once with `allow_policy_removal: true`.

The policies generated from `modes` are not covered by this guard: they follow `modes`, so moving a rule back to monitor removes its generated policy. The removal shows in the diff.

## Version conflicts

Each section has a version on the platform. The module reads it, sends it back with the write (`If-Match`), and fails when the platform's version has moved (HTTP 409 `STATE_VERSION_MISMATCH`), for example because someone saved a change in the UI during the run. It does not retry: look at what changed, then run again. HTTP 428 `IF_MATCH_REQUIRED` means the header did not arrive, typically because a proxy removed it.

A different 409, `RESERVED_SLUG`, means a policy in the files uses a slug that belongs to a policy Semgrep manages itself. Those policies are not in the export and are never touched; give your policy another slug.

After each write the module asks for a dry-run of the same file and fails if a difference remains (`verify: false` turns this off).

## Drift check

`state: in_sync` compares the files with the platform exactly like check mode, never writes (with or without `--check`), and fails the task when they differ, listing the difference. Run it on a schedule to catch changes made by hand in the Semgrep UI. A comment/block policy added on the platform shows up as a difference to remove; either add it to `remediation.yaml` or delete it on the platform.

## A product that is not switched on

A `secrets` section on a deployment without Semgrep Secrets fails with a message saying so. `skip_products_not_enabled: true` skips that section with a warning instead. The export leaves such a product out and says so.

## Options

| Option | Default | |
|---|---|---|
| `deployment_id` | required | Numeric deployment id |
| `api_token` | `SEMGREP_API_TOKEN` | Web API token, `no_log`. Not needed for `validated` |
| `state` | `present` | `present` reconciles, `exported` returns the current state as `policy`, `in_sync` is the drift check, `validated` checks the shape only |
| `policy` | | The desired state (a mapping). Required except for `exported` |
| `allow_policy_removal` | `false` | Let comment/block policies missing from the file be deleted |
| `skip_products_not_enabled` | `false` | Skip sections of products that are off, instead of failing |
| `verify` | `true` | Dry-run again after each write and fail on a remaining difference |
| `api_url` | `https://semgrep.dev` | |
| `timeout` | `60` | Seconds per call |
| `validate_certs` | `true` | |

Returned: `changed`, `msg`, `changes` (per section, per rule and per policy), `counts`, `applied`, `left_out`, `state_versions`, and `diff` in diff mode. On failure: `input_errors`, `validation_errors`, `would_delete` or `difference` as applicable. Ansible does not print a diff for a failed task, so set `ANSIBLE_CALLBACK_RESULT_FORMAT=yaml` to read `difference` line by line.

## Known limits

- **Custom rules cannot be deleted through a public API.** The file can stop a custom rule from running; the rule itself stays in the registry of the organisation.
- **Renaming a rule drops its exceptions** unless the file is rewritten with the new name. The old name becomes an unknown reference and the run fails, which is the signal to update the file.
- **The baseline rules of Semgrep Secrets cannot be listed**, so the export of `secrets` does not show them.
- **Supply Chain has no detection policy** in this API. Comment/block policies can still target it with a `product` condition.
- **A policy change takes up to about five minutes to reach scans.**
- The sections are written one after the other (code, secrets, comment/block policies). If the last one fails on a version conflict, the earlier ones are already written; the message says which.
- No automatic retry on network errors or rate limits; run again.

## Licence

MIT. The reconcile logic is ported from the public reference reconciler `semgrep/semgrep-policies-gitops` (MIT, Copyright (c) 2026 Semgrep, Inc.).
