"""Break the code on purpose, one place at a time, and check that the tests notice.

    uv run python tests/mutation_sweep.py

Each entry replaces one exact piece of text. A mutant "survives" when the test
suite still passes with the break in place; that is a hole in the tests.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = ROOT / "ansible_collections/semgrep/policy_as_code/plugins/module_utils/policy_core.py"
MODULE = ROOT / "ansible_collections/semgrep/policy_as_code/plugins/modules/semgrep_policy.py"

MUTANTS = [
    # --- diff -----------------------------------------------------------------------
    ("diff: added and removed swapped", CORE, 'out[kind + "_added"] += sorted(_sets(after, kind) - _sets(before, kind))',
     'out[kind + "_added"] += sorted(_sets(before, kind) - _sets(after, kind))'),
    ("diff: removed rules dropped", CORE, 'out[kind + "_removed"] += sorted(_sets(before, kind) - _sets(after, kind))', "pass"),
    ("diff: newly disabled rules dropped", CORE, 'out["disabled"] += sorted(_sets(after, "disabled") - _sets(before, "disabled"))', "pass"),
    ("diff: re-enabled rules dropped", CORE, 'out["enabled"] += sorted(_sets(before, "disabled") - _sets(after, "disabled"))', "pass"),
    ("diff: only `updates` entries read", CORE, 'for verb in ("creates", "updates", "deletes"):\n        for entry in dry.get(verb) or []:\n            before, after, key',
     'for verb in ("updates",):\n        for entry in dry.get(verb) or []:\n            before, after, key'),
    ("diff: exception delete shown as add", CORE, 'elif verb == "deletes":\n                    out["exceptions_removed"]', 'elif verb == "deletes":\n                    out["exceptions_added"]'),
    ("diff: pack shown as rule", CORE, '"ruleset" if key.get("rule_type") == "pack" else "rule",\n', '"rule",\n'),
    ("diff: tag shown as project", CORE, '"tag" if "tag" in str(key.get("scope_type")) else "project"', '"project"'),
    ("diff: policy deletes not listed", CORE, 'for entry in dry.get("deletes") or []:\n        before = entry.get("before") or {}', 'for entry in []:\n        before = entry.get("before") or {}'),
    ("diff: policy field changes miss `active`", CORE, 'for field in ("name", "active"):', 'for field in ("name",):'),
    ("diff: condition value changes missed", CORE, "            if added or removed:\n", "            if False:\n"),
    ("diff: removed action missed", CORE, 'lines.append("action removed: " + label)', "pass"),
    ("diff: text omits disabled rules", CORE, '("disabled", "-", "disabled:"), ', ""),
    ("diff: text omits policy updates", CORE, 'for item in change["updated"]:', 'for item in []:'),
    ("changed: deletes not counted", CORE, 'return sum(len(dry.get(verb) or []) for verb in ("creates", "updates", "deletes"))',
     'return sum(len(dry.get(verb) or []) for verb in ("creates", "updates"))'),
    ("changed: always true", CORE, 'result["changed"] = bool(plans)', 'result["changed"] = True'),
    # --- validation -----------------------------------------------------------------
    ("validate: unknown keys accepted", CORE, "        if key not in allowed:\n", "        if False:\n"),
    ("validate: enabled-and-disabled accepted", CORE, '        if rule in lists["disabled"]:\n', "        if False:\n"),
    ("validate: project and tag together accepted", CORE, 'if ("project" in exc) == ("tag" in exc):', 'if "project" not in exc and "tag" not in exc:'),
    ("validate: exception without rules accepted", CORE, "        if not rules and not rulesets:\n", "        if False:\n"),
    ("validate: bad exception action accepted", CORE, 'if exc.get("action") not in ("include", "exclude"):', 'if False:'),
    ("validate: duplicate exception accepted", CORE, "                if key in seen:\n", "                if False:\n"),
    ("validate: missing rulesets key accepted", CORE, 'if "rulesets" not in section:', 'if False:'),
    ("validate: duplicate names accepted", CORE, "        elif item in out:\n", "        elif False:\n"),
    ("validate: block without comment accepted", CORE, 'if "block" in kinds and "pr_comment" not in kinds:', 'if False:'),
    ("validate: reserved slug accepted", CORE, "        if effective.startswith(MANAGED_PREFIX):\n", "        if False:\n"),
    ("validate: duplicate slug accepted", CORE, "        if effective in slugs:\n", "        if False:\n"),
    ("validate: name in two modes accepted", CORE, "                if (kind, name) in seen:\n", "                if False:\n"),
    ("validate: mode for a ruleset that does not run accepted", CORE, 'if kind == "rulesets" and running is not None and name not in running:', 'if False:'),
    ("validate: mode for a disabled rule accepted", CORE, 'if kind == "rules" and name in disabled:', 'if False:'),
    ("validate: not run before the API is called", CORE, "    errors = validate(doc)\n    if errors:\n        raise InputError(errors)\n    bundles = build(doc)", "    bundles = build(doc)"),
    # --- guards ---------------------------------------------------------------------
    ("guard: omission guard removed", CORE, "if doomed and not allow_policy_removal:", "if False:"),
    ("guard: fires even when removal is allowed", CORE, "if doomed and not allow_policy_removal:", "if doomed:"),
    ("guard: generated policies blocked too", CORE, '              if not str(p["slug"]).startswith(MANAGED_PREFIX)]', "              ]"),
    ("guard: in-band validation errors ignored", CORE, "        if problems:\n            invalid +=", "        if False:\n            invalid +="),
    ("guard: validation errors do not stop the run", CORE, "    if invalid:\n        raise Stop(", "    if False:\n        raise Stop("),
    ("guard: check mode writes", CORE, "if check_mode or not plans:", "if not plans:"),
    ("guard: unchanged bundles are written anyway", CORE, "        if count:\n            plans.append((label, version))", "        plans.append((label, version))"),
    ("guard: If-Match not sent", CORE, '{"bundle": bundle}, {"If-Match": state_version})', '{"bundle": bundle}, {})'),
    ("guard: If-Match carries the dry-run version", CORE, "            plans.append((label, version))", '            plans.append((label, dry.get("state_version")))'),
    ("guard: version drift during the read ignored", CORE, 'if dry.get("state_version") and dry["state_version"] != version:', "if False:"),
    ("guard: post-write check skipped", CORE, "        if verify:\n", "        if False:\n"),
    ("guard: product not enabled skipped silently", CORE, "                if skip_products_not_enabled:\n", "                if True:\n"),
    ("guard: HTTP errors treated as success", CORE, "        if not 200 <= status < 300:\n", "        if False:\n"),
    ("guard: reserved slug reported as a generic error", CORE, 'if err.code == "RESERVED_SLUG":', "if False:"),
    ("guard: every 409 is a version conflict", CORE, "(err.status == 409 and not err.code)", "err.status == 409"),
    ("drift: compare-only mode writes", CORE, "    if compare_only:\n        if plans:", "    if False:\n        if plans:"),
    ("drift: a difference does not fail", CORE, "        if plans:\n            total = ", "        if False:\n            total = "),
    ("drift: difference lines not returned", CORE, 'difference=result["diff_text"].splitlines(), counts=', "counts="),
    ("validate: check_document skips validation", CORE, '    errors = validate(doc)\n    if errors:\n        raise InputError(errors)\n    return {"changed"',
     '    return {"changed"'),
    ("files: empty file accepted", CORE, "        if content is None:\n", "        if False:\n"),
    ("files: unknown key in remediation.yaml accepted", CORE, "                if key in REMEDIATION_FILE_KEYS:\n", "                if True:\n"),
    ("files: no file at all accepted", CORE, "    if not any(name in files for name in known):\n", "    if False:\n"),
    ("files: stray file accepted", CORE, "        if name not in known:\n", "        if False:\n"),
    ("files: split drops an empty policies list", CORE, "            if content:\n                out[name] = content", "            if content.get(\"policies\"):\n                out[name] = content"),
    # --- modes mapping --------------------------------------------------------------
    ("modes: block policy lacks the block action", CORE, '        if mode == "block":\n            actions.insert', '        if False:\n            actions.insert'),
    ("modes: rule override not carved out", CORE, "            if carve:\n", "            if False:\n"),
    ("modes: comment ruleset also carves comment rules", CORE, "lower = [m for m in MODES[:MODES.index(mode)]]", "lower = [m for m in MODES[:2]]"),
    ("build: exception action dropped", CORE, 'exception_type=exc["action"]', 'exception_type="exclude"'),
    ("build: ruleset exception sent as rule", CORE, '(("rules", "rule"), ("rulesets", "pack"))', '(("rules", "rule"), ("rulesets", "rule"))'),
    ("build: condition mode dropped", CORE, '"mode": c.get("mode", "any")}\n                       for c in policy["conditions"]]', '"mode": "any"}\n                       for c in policy["conditions"]]'),
    ("export: generated policies not checked against modes", CORE, "    if same:\n", "    if True:\n"),
    # --- module ---------------------------------------------------------------------
    ("module: token not marked no_log", MODULE, "no_log=True, ", ""),
    ("module: check mode not passed on", MODULE, "check_mode=module.check_mode,", "check_mode=False,"),
    ("module: removal always allowed", MODULE, 'allow_policy_removal=module.params["allow_policy_removal"],', "allow_policy_removal=True,"),
    ("module: diff shown without diff mode", MODULE, '    if module._diff:\n        result["diff"]', '    if True:\n        result["diff"]'),
    ("module: error body ignored", MODULE, 'raw = info.get("body")', "raw = None"),
    ("module: drift state applies", MODULE, 'compare_only=state == "in_sync",', "compare_only=False,"),
    ("module: validation needs a token", MODULE, '    if state == "validated":', "    if False:"),
    ("module: missing token not refused", MODULE, '    if not module.params["api_token"]:', "    if False:"),
]


def main():
    survived = []
    for label, path, old, new in MUTANTS:
        text = path.read_text()
        if text.count(old) != 1:
            print("BAD MUTANT (text found %d times): %s" % (text.count(old), label))
            survived.append(label)
            continue
        path.write_text(text.replace(old, new))
        try:
            run = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider"],
                                 cwd=ROOT, capture_output=True, text=True)
        finally:
            path.write_text(text)
        if run.returncode == 0:
            survived.append(label)
            print("SURVIVED: " + label)
    print("%d mutants, %d caught, %d survived" % (len(MUTANTS), len(MUTANTS) - len(survived), len(survived)))
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
