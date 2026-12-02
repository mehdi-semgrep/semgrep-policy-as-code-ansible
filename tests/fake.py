"""An in-memory Semgrep Policies V2 API that behaves the way the real one was seen to behave.

Reproduced from dry-runs and rejected writes against live deployments:
- validation errors come inside an HTTP 200, with an empty diff, all at once;
- a PUT replaces the whole bundle, so anything left out is deleted;
- unknown keys, at the top level and inside entries, are ignored without a word;
- a rule that is both enabled and disabled is accepted;
- order and duplicates in rule lists are not a change;
- a detection change is one `updates` entry with whole lists before and after;
- exceptions and comment/block policies are one entry each;
- writes need If-Match (428 without, 409 when stale);
- a product that is not switched on answers 404 PRODUCT_NOT_ENABLED.

Seen on rejected writes (2026-12-02): 428 IF_MATCH_REQUIRED, 409
STATE_VERSION_MISMATCH with `current_state_version`, and HTTP 400
UNKNOWN_REFERENCE with `missing_references` for a bad reference. A write that
changes nothing answers 200 and keeps the version.
"""

import copy
import hashlib
import json
import re

BASE = "/api/policies/v2/deployments/%d/"
UNKNOWN_REF = ("The bundle references projects, tags, rules, or rulesets that do not exist in this deployment. "
               "Nothing is auto-created; fix or remove the listed references and retry.")
CONDITION_TYPES = {"repository", "repository_tag", "primary_ref", "ref", "severity", "confidence", "product", "rule",
                   "ruleset", "malicious_dependency", "full_scan"}
ACTION_TYPES = {"block", "pr_comment", "jira", "slack_app", "webhook", "triage"}
REF_KIND = {"rule": "rule", "ruleset": "ruleset", "repository": "project", "repository_tag": "project_tag"}


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _version(obj):
    return hashlib.md5(json.dumps(obj, sort_keys=True).encode()).hexdigest()


class FakeSemgrep:
    def __init__(self, deployment_id=1, token="good-token"):
        self.base = BASE % deployment_id
        self.token = token
        self.slug = "test-deployment"
        self.rules = {"r.one", "r.two", "r.three", "r.four", "s.secret-one"}
        self.rulesets = {"p/default", "p/comment", "p/extra", "p/secrets"}
        self.projects = {"group/app1", "group/app2"}
        self.tags = {"backend", "legacy"}
        self.enabled = {"code"}
        self.detection = {
            "code": {"rulesets": ["p/comment", "p/default"], "rules": [], "disabled": [], "exceptions": []},
            "secrets": {"rulesets": ["p/secrets"], "rules": [], "disabled": [], "exceptions": []},
        }
        self.policies = [{
            "slug": "default-block-malicious-dependencies", "name": "Default - Block Malicious Dependencies", "active": True,
            "filters": {"mode": "all", "conditions": [{"type": "product", "values": ["sca"], "mode": "any"},
                                                      {"type": "malicious_dependency", "values": ["malicious"], "mode": "any"}]},
            "actions": [{"type": "block", "config": {}}, {"type": "pr_comment", "config": {}}],
        }]
        self._salt = {}  # bundle -> counter, bumped by outside changes that leave the content alone
        self.log = []  # (method, path, headers)
        self.writes = 0
        # failure injection
        self.change_after_read = None  # bundle label: an outside change lands right after the next GET
        self.ignore_writes = False  # answer 200 to PUT and store nothing
        self.drop_if_match = False  # a proxy that strips the header
        self.fail_with = None  # (status, body) for every call
        # Slugs of policies Semgrep manages itself. They are not in the bundle; a write that uses one is refused
        # with 409 RESERVED_SLUG (API reference; not observed live, and it is not known whether a dry-run reports it).
        self.reserved_slugs = set()

    # ---- state helpers -------------------------------------------------
    def version(self, label):
        content = self.policies if label == "policies" else self.detection[label]
        return _version([content, self._salt.get(label, 0)])

    def touch(self, label):
        """Someone changed this bundle in the UI."""
        self._salt[label] = self._salt.get(label, 0) + 1

    def snapshot(self):
        return copy.deepcopy((self.detection, self.policies))

    # ---- transport -------------------------------------------------------
    def __call__(self, method, path, body, headers):
        headers = dict(headers or {})
        self.log.append((method, path, headers))
        if self.fail_with:
            return self.fail_with
        if headers.get("Authorization", "Bearer " + self.token) != "Bearer " + self.token:
            return 401, {"error": "Unauthorized"}
        if not path.startswith(self.base):
            return 404, {"error": "Not found"}
        rest = path[len(self.base):]
        dry = rest.endswith(":dryRun")
        rest = rest[:-len(":dryRun")] if dry else rest
        if rest == "remediation-policies":
            label = "policies"
        elif rest.startswith("detection-policy/"):
            label = rest.split("/", 1)[1]
            if label not in self.detection:
                return 404, {"error": "Not found"}
            if label not in self.enabled:
                return 404, {"error": "Semgrep %s is not enabled for this deployment." % label.capitalize(),
                             "code": "PRODUCT_NOT_ENABLED", "product": label}
        else:
            return 404, {"error": "Not found"}
        if method == "GET" and not dry:
            answer = 200, {"bundle": self._read(label), "state_version": self.version(label)}
            if self.change_after_read == label:
                self.change_after_read = None
                self.touch(label)
            return answer
        bundle = (body or {}).get("bundle")
        if not isinstance(bundle, dict):
            return 400, {"error": "Invalid request", "violations": ["bundle is required"]}
        if method == "POST" and dry:
            return self._candidate(label, bundle, write=False)
        if method == "PUT" and not dry:
            self.writes += 1
            sent = None if self.drop_if_match else headers.get("If-Match")
            if not sent:
                return 428, {"error": "If-Match header is required.", "code": "IF_MATCH_REQUIRED"}
            if sent != self.version(label):
                return 409, {"error": "The state changed since it was read.", "code": "STATE_VERSION_MISMATCH",
                             "current_state_version": self.version(label)}
            return self._candidate(label, bundle, write=True)
        return 405, {"error": "Method not allowed"}

    def _read(self, label):
        if label == "policies":
            return {"deployment_slug": self.slug, "policies": copy.deepcopy(self.policies)}
        return dict(copy.deepcopy(self.detection[label]), deployment_slug=self.slug, product=label)

    # ---- candidate handling ----------------------------------------------
    def _candidate(self, label, bundle, write):
        if label == "policies":
            status, parsed, errors = self._parse_policies(bundle)
        else:
            status, parsed, errors = self._parse_detection(bundle)
        if status != 200:
            return status, parsed
        version = self.version(label)
        empty = {"creates": [], "updates": [], "deletes": [], "validation_errors": []}
        if errors:
            if write:
                refs = [e["context"] for e in errors if e["code"] == "UNKNOWN_REFERENCE"]
                return 400, {"error": errors[0]["message"], "code": errors[0]["code"], "missing_references": refs}
            return 200, dict(empty, state_version=version, validation_errors=errors)
        if write and label == "policies" and self.reserved_slugs & set(p["slug"] for p in parsed):
            return 409, {"error": "The slug is reserved for a system-managed policy.", "code": "RESERVED_SLUG"}
        if write:
            if not self.ignore_writes:
                if label == "policies":
                    self.policies = parsed
                else:
                    self.detection[label] = parsed
            return 200, {"bundle": self._read(label), "state_version": self.version(label)}
        diff = self._diff_policies(parsed) if label == "policies" else self._diff_detection(label, parsed)
        return 200, dict(empty, state_version=version, **diff)

    def _parse_detection(self, bundle):
        out = {"rulesets": list(bundle.get("rulesets") or []), "rules": list(bundle.get("rules") or []),
               "disabled": list(bundle.get("disabled") or []), "exceptions": []}
        errors = []
        seen = set()
        for exc in bundle.get("exceptions") or []:
            if exc.get("project") and exc.get("project_tag_name"):
                return 400, {"error": "Parse error: should not have multiple \"scope_target\" oneof fields"}, None
            violations = []
            if not exc.get("rule"):
                violations.append("rule must not be empty")
            if exc.get("rule_type") not in ("rule", "pack"):
                violations.append("rule_type must be one of: rule, pack")
            if exc.get("exception_type") not in ("include", "exclude"):
                violations.append("exception_type must be one of: include, exclude")
            if violations:
                return 400, {"error": "Invalid request", "violations": violations}, None
            scope = ("project", exc["project"]) if exc.get("project") else ("project_tag", exc.get("project_tag_name"))
            key = scope + (exc["rule"], exc["rule_type"])
            if key in seen:
                errors.append({"code": "INVALID_BUNDLE", "policy_slug": "", "context": {},
                               "message": "The bundle contains more than one exception for %s '%s' on rule '%s'."
                                          % (scope[0], scope[1], exc["rule"])})
            seen.add(key)
            self._ref(errors, scope[0], scope[1])
            self._ref(errors, "ruleset" if exc["rule_type"] == "pack" else "rule", exc["rule"])
            entry = {"exception_type": exc["exception_type"], "rule": exc["rule"], "rule_type": exc["rule_type"]}
            entry["project" if scope[0] == "project" else "project_tag_name"] = scope[1]
            out["exceptions"].append(entry)
        for name in out["rules"] + out["disabled"]:
            self._ref(errors, "rule", name)
        for name in out["rulesets"]:
            self._ref(errors, "ruleset", name)
        return 200, out, errors

    def _ref(self, errors, kind, value):
        known = {"rule": self.rules, "ruleset": self.rulesets, "project": self.projects, "project_tag": self.tags}[kind]
        if value not in known and not any(e["context"] == {"kind": kind, "value": value} for e in errors):
            errors.append({"code": "UNKNOWN_REFERENCE", "message": UNKNOWN_REF, "policy_slug": "",
                           "context": {"kind": kind, "value": value}})

    def _diff_detection(self, label, new):
        old = self.detection[label]
        diff = {"creates": [], "updates": [], "deletes": []}
        lists = ("rulesets", "rules", "disabled")
        if any(set(old[k]) != set(new[k]) for k in lists):
            diff["updates"].append({"kind": "DetectionPolicy", "key": {"product": label},
                                    "before": dict((k, sorted(set(old[k]))) for k in lists),
                                    "after": dict((k, list(new[k])) for k in lists)})

        def keyed(bundle):
            out = {}
            for exc in bundle["exceptions"]:
                scope = ("project", exc["project"]) if exc.get("project") else ("project_tag", exc["project_tag_name"])
                out[scope + (exc["rule"], exc["rule_type"])] = exc
            return out

        before, after = keyed(old), keyed(new)
        for key in sorted(set(before) | set(after)):
            entry = {"kind": "DetectionPolicyException",
                     "key": {"scope_type": key[0], "scope_target": key[1], "rule": key[2], "rule_type": key[3]}}
            side = lambda exc: {"exception_type": exc["exception_type"], "rulesets": [], "rules": [], "disabled": []}
            if key not in before:
                diff["creates"].append(dict(entry, after=side(after[key])))
            elif key not in after:
                diff["deletes"].append(dict(entry, before=side(before[key])))
            elif before[key]["exception_type"] != after[key]["exception_type"]:
                diff["updates"].append(dict(entry, before=side(before[key]), after=side(after[key])))
        return diff

    def _parse_policies(self, bundle):
        out, errors, slugs = [], [], set()
        for raw in bundle.get("policies") or []:
            if not raw.get("name"):
                return 400, {"error": "Invalid request", "violations": ["name must not be empty"]}, None
            slug = raw.get("slug") or _slug(raw["name"])
            filters = raw.get("filters") or {}
            policy = {
                "slug": slug, "name": raw["name"], "active": raw.get("active", True),
                "filters": {"mode": filters.get("mode", "all"),
                            "conditions": [{"type": c.get("type"), "values": list(c.get("values") or []),
                                            "mode": c.get("mode", "any")} for c in filters.get("conditions") or []]},
                "actions": [{"type": a.get("type"), "config": a.get("config") or {}} for a in raw.get("actions") or []],
            }
            if slug in slugs:
                errors.append({"code": "INVALID_BUNDLE", "policy_slug": "", "context": {},
                               "message": "The bundle contains more than one remediation policy with slug '%s'." % slug})
            slugs.add(slug)
            for cond in policy["filters"]["conditions"]:
                if cond["type"] not in CONDITION_TYPES:
                    errors.append({"code": "UNSUPPORTED_CONDITION_TYPE", "policy_slug": slug,
                                   "context": {"condition_type": cond["type"]},
                                   "message": "The condition type '%s' on remediation policy '%s' is not supported by this API."
                                              % (cond["type"], slug)})
                elif cond["type"] in REF_KIND:
                    for value in cond["values"]:
                        self._ref(errors, REF_KIND[cond["type"]], value)
            kinds = [a["type"] for a in policy["actions"]]
            for kind in kinds:
                if kind not in ACTION_TYPES:
                    errors.append({"code": "UNSUPPORTED_ACTION_TYPE", "policy_slug": slug, "context": {"action_type": kind},
                                   "message": "The action type '%s' on remediation policy '%s' is not supported by this API."
                                              % (kind, slug)})
            if "block" in kinds and "pr_comment" not in kinds:
                errors.append({"code": "MISSING_DEPENDENT_ACTION", "policy_slug": slug,
                               "context": {"missing_companion": "pr_comment", "action_type": "block"},
                               "message": "Remediation policy '%s' uses the 'block' action, which requires a 'pr_comment' "
                                          "action in the same policy." % slug})
            out.append(policy)
        return 200, out, errors

    def _diff_policies(self, new):
        before = dict((p["slug"], p) for p in self.policies)
        after = dict((p["slug"], p) for p in new)
        diff = {"creates": [], "updates": [], "deletes": []}
        for slug in [p["slug"] for p in new if p["slug"] not in before]:
            diff["creates"].append({"kind": "RemediationPolicy", "key": {"slug": slug}, "after": copy.deepcopy(after[slug])})
        for slug in [p["slug"] for p in new if p["slug"] in before and before[p["slug"]] != p]:
            diff["updates"].append({"kind": "RemediationPolicy", "key": {"slug": slug},
                                    "before": copy.deepcopy(before[slug]), "after": copy.deepcopy(after[slug])})
        for slug in [p["slug"] for p in self.policies if p["slug"] not in after]:
            diff["deletes"].append({"kind": "RemediationPolicy", "key": {"slug": slug}, "before": copy.deepcopy(before[slug])})
        return diff
