# Changelog

## 0.2.0

- `state: in_sync`: a drift check that never writes and fails when Semgrep differs from the files.
- `state: validated`: checks the shape of the files with no token and no network.
- The three files of a policy repository (`detection-code.yaml`, `detection-secrets.yaml`, `remediation.yaml`) through the `policy_files` lookup and filter; the playbooks take `policy_dir`.
- A 409 is reported as a version conflict only when it is one; `RESERVED_SLUG` has its own message.
- A 403 says what is usually wrong with the token.
- GitLab example: `validate`, `check`, `apply` and scheduled `drift` jobs.
- Passes `ansible-test sanity`.

## 0.1.0

- Module `semgrep_policy`: export, check mode through the API's dry-run, per-rule diff, apply with version checks, removal guard, `modes` shorthand.
