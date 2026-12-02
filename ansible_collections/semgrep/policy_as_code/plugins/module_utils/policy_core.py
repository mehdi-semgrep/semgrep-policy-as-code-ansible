# -*- coding: utf-8 -*-
# MIT License. Reconcile logic ported from semgrep/semgrep-policies-gitops
# (Copyright (c) 2026 Semgrep, Inc., MIT), rewritten to depend on the
# standard library only.
"""Desired-state handling for Semgrep detection and comment/block policies.

Everything here is plain Python with no I/O of its own. The caller supplies a
``transport(method, path, body, headers) -> (status, body)`` callable, which
the module wires to Ansible's HTTP helper and the tests wire to an in-memory
Semgrep.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re

PRODUCTS = ("code", "secrets")
MODES = ("monitor", "comment", "block")
TOP_KEYS = PRODUCTS + ("modes", "policies")
DETECTION_KEYS = ("rulesets", "rules", "disabled", "exceptions")
EXCEPTION_KEYS = ("project", "tag", "action", "rules", "rulesets")
POLICY_KEYS = ("name", "slug", "active", "match", "conditions", "actions")
CONDITION_KEYS = ("type", "values", "mode")
ACTION_KEYS = ("type", "config")
MODE_KEYS = ("rulesets", "rules")

# Slugs of the comment/block policies this module generates from `modes`.
MANAGED_PREFIX = "managed-mode-"
MANAGED = (
    # (slug suffix, mode, kind, display name)
    ("block-rulesets", "block", "rulesets", "Managed mode: block (rulesets)"),
    ("block-rules", "block", "rules", "Managed mode: block (rules)"),
    ("comment-rulesets", "comment", "rulesets", "Managed mode: comment (rulesets)"),
    ("comment-rules", "comment", "rules", "Managed mode: comment (rules)"),
)
ACTION_ALIASES = {"comment": "pr_comment"}
ACTION_EXPORT = {"pr_comment": "comment"}
SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

DETECTION_PATH = "detection-policy/%s"
REMEDIATION_PATH = "remediation-policies"
REMEDIATION = "policies"  # bundle label used in results


class InputError(Exception):
    """The desired-state document is wrong. Raised before any API call."""

    def __init__(self, errors):
        self.errors = list(errors)
        Exception.__init__(self, "; ".join(self.errors))


class ApiError(Exception):
    """An HTTP error answer from the API."""

    def __init__(self, status, body, what):
        self.status = status
        self.body = body if isinstance(body, dict) else {"error": str(body)[:400]}
        self.code = self.body.get("code") or ""
        self.what = what
        Exception.__init__(self, "%s -> HTTP %s %s" % (what, status, self.code))


class Stop(Exception):
    """The run must stop with a message for a person. ``details`` goes into the result."""

    def __init__(self, msg, **details):
        self.msg = msg
        self.details = details
        Exception.__init__(self, msg)


# --------------------------------------------------------------------------
# Validation of the desired-state document
# --------------------------------------------------------------------------

def _is_str(value):
    return isinstance(value, str) and value.strip() == value and value != ""


def _unknown(errors, where, mapping, allowed):
    for key in mapping:
        if key not in allowed:
            errors.append("%s: unknown key `%s` (allowed: %s)" % (where, key, ", ".join(allowed)))


def _names(errors, where, value):
    """A list of distinct, non-empty strings. Returns the list, or [] when it is not usable."""
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append("%s must be a list" % where)
        return []
    out = []
    for item in value:
        if not _is_str(item):
            errors.append("%s: every entry must be a non-empty string without surrounding spaces, got %r" % (where, item))
        elif item in out:
            errors.append("%s: `%s` is listed twice" % (where, item))
        else:
            out.append(item)
    return out


def slugify(name):
    return re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")


def _validate_detection(errors, product, section):
    where = product
    if not isinstance(section, dict):
        errors.append("%s must be a mapping" % where)
        return
    _unknown(errors, where, section, DETECTION_KEYS)
    if "rulesets" not in section:
        errors.append("%s: `rulesets` is required (write `rulesets: []` to run no ruleset on purpose)" % where)
    lists = dict((key, _names(errors, "%s.%s" % (where, key), section.get(key))) for key in ("rulesets", "rules", "disabled"))
    for rule in lists["rules"]:
        if rule in lists["disabled"]:
            errors.append("%s: rule `%s` is both in `rules` and in `disabled`" % (where, rule))
    exceptions = section.get("exceptions")
    if exceptions is None:
        return
    if not isinstance(exceptions, list):
        errors.append("%s.exceptions must be a list" % where)
        return
    seen = {}
    for index, exc in enumerate(exceptions):
        ewhere = "%s.exceptions[%d]" % (where, index + 1)
        if not isinstance(exc, dict):
            errors.append("%s must be a mapping" % ewhere)
            continue
        _unknown(errors, ewhere, exc, EXCEPTION_KEYS)
        if ("project" in exc) == ("tag" in exc):
            errors.append("%s must set exactly one of `project` or `tag`" % ewhere)
            continue
        scope = "project" if "project" in exc else "tag"
        if not _is_str(exc[scope]):
            errors.append("%s: `%s` must be a non-empty string" % (ewhere, scope))
            continue
        if exc.get("action") not in ("include", "exclude"):
            errors.append("%s: `action` must be `include` or `exclude`, got %r" % (ewhere, exc.get("action")))
        rules = _names(errors, ewhere + ".rules", exc.get("rules"))
        rulesets = _names(errors, ewhere + ".rulesets", exc.get("rulesets"))
        if not rules and not rulesets:
            errors.append("%s names no rule and no ruleset" % ewhere)
        for kind, names in (("rule", rules), ("ruleset", rulesets)):
            for name in names:
                key = (scope, exc[scope], kind, name)
                if key in seen:
                    errors.append("%s: %s `%s` already has an exception for %s `%s` (in exceptions[%d])"
                                  % (ewhere, kind, name, scope, exc[scope], seen[key]))
                seen[key] = index + 1


def _action_type(action):
    kind = action if isinstance(action, str) else action.get("type")
    return ACTION_ALIASES.get(kind, kind)


def _validate_policies(errors, policies):
    if not isinstance(policies, list):
        errors.append("policies must be a list")
        return
    slugs = {}
    for index, policy in enumerate(policies):
        where = "policies[%d]" % (index + 1)
        if not isinstance(policy, dict):
            errors.append("%s must be a mapping" % where)
            continue
        _unknown(errors, where, policy, POLICY_KEYS)
        name = policy.get("name")
        if not _is_str(name):
            errors.append("%s: `name` is required" % where)
            continue
        where = "%s (%s)" % (where, name)
        slug = policy.get("slug")
        if slug is not None and not (isinstance(slug, str) and SLUG_RE.match(slug)):
            errors.append("%s: `slug` must be lower-case letters, digits and single dashes, got %r" % (where, slug))
            continue
        effective = slug or slugify(name)
        if effective.startswith(MANAGED_PREFIX):
            errors.append("%s: slugs starting with `%s` are reserved for the policies generated from `modes`"
                          % (where, MANAGED_PREFIX))
        if effective in slugs:
            errors.append("%s: slug `%s` is already used by policies[%d]" % (where, effective, slugs[effective]))
        slugs[effective] = index + 1
        if "active" in policy and not isinstance(policy["active"], bool):
            errors.append("%s: `active` must be true or false" % where)
        if policy.get("match", "all") not in ("all", "any"):
            errors.append("%s: `match` must be `all` or `any`, got %r" % (where, policy.get("match")))
        conditions = policy.get("conditions")
        if not isinstance(conditions, list) or not conditions:
            errors.append("%s: `conditions` must be a non-empty list" % where)
        else:
            for cindex, cond in enumerate(conditions):
                cwhere = "%s conditions[%d]" % (where, cindex + 1)
                if not isinstance(cond, dict):
                    errors.append("%s must be a mapping" % cwhere)
                    continue
                _unknown(errors, cwhere, cond, CONDITION_KEYS)
                if not _is_str(cond.get("type")):
                    errors.append("%s: `type` is required" % cwhere)
                values = cond.get("values")
                if not isinstance(values, list) or not values or not all(_is_str(v) for v in values):
                    errors.append("%s: `values` must be a non-empty list of strings (quote true, false and numbers)" % cwhere)
                if cond.get("mode", "any") not in ("any", "none"):
                    errors.append("%s: `mode` must be `any` or `none`, got %r" % (cwhere, cond.get("mode")))
        actions = policy.get("actions")
        if not isinstance(actions, list) or not actions:
            errors.append("%s: `actions` must be a non-empty list" % where)
            continue
        kinds = []
        for aindex, action in enumerate(actions):
            awhere = "%s actions[%d]" % (where, aindex + 1)
            if isinstance(action, dict):
                _unknown(errors, awhere, action, ACTION_KEYS)
                if not _is_str(action.get("type")):
                    errors.append("%s: `type` is required" % awhere)
                    continue
                if not isinstance(action.get("config", {}), dict):
                    errors.append("%s: `config` must be a mapping" % awhere)
            elif not _is_str(action):
                errors.append("%s must be an action name or a mapping with `type`" % awhere)
                continue
            kind = _action_type(action)
            if kind in kinds:
                errors.append("%s: action `%s` is listed twice" % (awhere, kind))
            kinds.append(kind)
        if "block" in kinds and "pr_comment" not in kinds:
            errors.append("%s: `block` needs `comment` in the same policy" % where)


def _validate_modes(errors, doc):
    modes = doc["modes"]
    if not isinstance(modes, dict):
        errors.append("modes must be a mapping")
        return
    _unknown(errors, "modes", modes, MODES)
    running = None
    disabled = set()
    for product in PRODUCTS:
        section = doc.get(product)
        if isinstance(section, dict):
            running = (running or set()) | set(n for n in (section.get("rulesets") or []) if isinstance(n, str))
            disabled |= set(n for n in (section.get("disabled") or []) if isinstance(n, str))
    seen = {}
    for mode in MODES:
        entry = modes.get(mode)
        if entry is None:
            continue
        where = "modes.%s" % mode
        if not isinstance(entry, dict):
            errors.append("%s must be a mapping with `rulesets` and/or `rules`" % where)
            continue
        _unknown(errors, where, entry, MODE_KEYS)
        for kind in MODE_KEYS:
            for name in _names(errors, "%s.%s" % (where, kind), entry.get(kind)):
                if (kind, name) in seen:
                    errors.append("%s.%s: `%s` is also under modes.%s" % (where, kind, name, seen[(kind, name)]))
                seen[(kind, name)] = mode
                if kind == "rulesets" and running is not None and name not in running:
                    errors.append("%s.rulesets: `%s` is not in the `rulesets` of any detection section, so it does not run" % (where, name))
                if kind == "rules" and name in disabled:
                    errors.append("%s.rules: `%s` is in `disabled`, so it does not run" % (where, name))


def validate(doc):
    """Return every problem found in the document, as a list of strings."""
    if not isinstance(doc, dict):
        return ["the policy document must be a mapping"]
    errors = []
    _unknown(errors, "policy", doc, TOP_KEYS)
    if not any(key in doc for key in TOP_KEYS):
        errors.append("the policy document manages nothing: add at least one of %s" % ", ".join(TOP_KEYS))
    for product in PRODUCTS:
        if product in doc:
            _validate_detection(errors, product, doc[product])
    if "policies" in doc:
        _validate_policies(errors, doc["policies"])
    if "modes" in doc:
        _validate_modes(errors, doc)
    return errors


# --------------------------------------------------------------------------
# Document -> API bundles, and back
# --------------------------------------------------------------------------

def _mode_names(doc, mode, kind):
    return sorted(((doc.get("modes") or {}).get(mode) or {}).get(kind) or [])


def managed_policies(doc):
    """The comment/block policies that express `modes`. A rule's own mode wins over its ruleset's."""
    out = []
    for suffix, mode, kind, name in MANAGED:
        names = _mode_names(doc, mode, kind)
        if not names:
            continue
        conditions = [{"type": kind[:-1], "values": names, "mode": "any"}]
        if kind == "rulesets":
            lower = list(MODES[:MODES.index(mode)])
            carve = sorted(set(rule for m in lower for rule in _mode_names(doc, m, "rules")))
            if carve:
                conditions.append({"type": "rule", "values": carve, "mode": "none"})
        actions = [{"type": "pr_comment", "config": {}}]
        if mode == "block":
            actions.insert(0, {"type": "block", "config": {}})
        out.append({"slug": MANAGED_PREFIX + suffix, "name": name, "active": True,
                    "filters": {"mode": "all", "conditions": conditions}, "actions": actions})
    return out


def _policy_to_api(policy):
    out = {}
    if policy.get("slug"):
        out["slug"] = policy["slug"]
    out["name"] = policy["name"]
    out["active"] = policy.get("active", True)
    out["filters"] = {
        "mode": policy.get("match", "all"),
        "conditions": [{"type": c["type"], "values": list(c["values"]), "mode": c.get("mode", "any")}
                       for c in policy["conditions"]],
    }
    out["actions"] = [{"type": _action_type(a), "config": dict(a.get("config") or {}) if isinstance(a, dict) else {}}
                      for a in policy["actions"]]
    return out


def build(doc):
    """Turn a validated document into ``{bundle label: API bundle}`` for the bundles it manages."""
    bundles = {}
    for product in PRODUCTS:
        if product not in doc:
            continue
        section = doc[product]
        exceptions = []
        for exc in section.get("exceptions") or []:
            scope = {"project": exc["project"]} if "project" in exc else {"project_tag_name": exc["tag"]}
            for kind, rule_type in (("rules", "rule"), ("rulesets", "pack")):
                for name in exc.get(kind) or []:
                    exceptions.append(dict(scope, exception_type=exc["action"], rule=name, rule_type=rule_type))
        bundles[product] = {
            "rulesets": list(section.get("rulesets") or []),
            "rules": list(section.get("rules") or []),
            "disabled": list(section.get("disabled") or []),
            "exceptions": exceptions,
        }
    if "policies" in doc or "modes" in doc:
        bundles[REMEDIATION] = {"policies": [_policy_to_api(p) for p in doc.get("policies") or []] + managed_policies(doc)}
    return bundles


def _detection_to_doc(bundle):
    grouped = []
    index = {}
    for exc in bundle.get("exceptions") or []:
        scope = ("project", exc["project"]) if exc.get("project") else ("tag", exc.get("project_tag_name"))
        key = scope + (exc.get("exception_type"),)
        if key not in index:
            index[key] = {scope[0]: scope[1], "action": exc.get("exception_type")}
            grouped.append(index[key])
        kind = "rulesets" if exc.get("rule_type") == "pack" else "rules"
        index[key].setdefault(kind, []).append(exc.get("rule"))
    return {
        "rulesets": list(bundle.get("rulesets") or []),
        "rules": list(bundle.get("rules") or []),
        "disabled": list(bundle.get("disabled") or []),
        "exceptions": grouped,
    }


def _policy_to_doc(policy):
    filters = policy.get("filters") or {}
    out = {"name": policy.get("name"), "slug": policy.get("slug"), "active": policy.get("active", True)}
    if filters.get("mode", "all") != "all":
        out["match"] = filters["mode"]
    out["conditions"] = []
    for cond in filters.get("conditions") or []:
        entry = {"type": cond.get("type"), "values": list(cond.get("values") or [])}
        if cond.get("mode", "any") != "any":
            entry["mode"] = cond["mode"]
        out["conditions"].append(entry)
    out["actions"] = []
    for action in policy.get("actions") or []:
        kind = ACTION_EXPORT.get(action.get("type"), action.get("type"))
        out["actions"].append({"type": kind, "config": action["config"]} if action.get("config") else kind)
    return out


def _comparable(policy):
    return {
        "active": policy.get("active", True),
        "filters": {"mode": (policy.get("filters") or {}).get("mode", "all"),
                    "conditions": [{"type": c.get("type"), "values": sorted(c.get("values") or []), "mode": c.get("mode", "any")}
                                   for c in (policy.get("filters") or {}).get("conditions") or []]},
        "actions": sorted((a.get("type"), repr(sorted((a.get("config") or {}).items()))) for a in policy.get("actions") or []),
    }


def to_document(detection, remediation):
    """Platform state -> desired-state document. Returns ``(doc, warnings)``.

    ``detection`` maps product to its bundle; ``remediation`` is the comment/block bundle.
    Generated policies are folded back into `modes` only when doing so gives the same policies again.
    """
    doc = {}
    warnings = []
    for product in PRODUCTS:
        if product in detection:
            doc[product] = _detection_to_doc(detection[product])
    hand = []
    generated = {}
    for policy in remediation.get("policies") or []:
        slug = policy.get("slug") or ""
        if slug.startswith(MANAGED_PREFIX):
            generated[slug] = policy
        else:
            hand.append(_policy_to_doc(policy))
    modes = {}
    carved = set()
    for suffix, mode, kind, _name in MANAGED:
        policy = generated.get(MANAGED_PREFIX + suffix)
        if policy:
            conditions = (policy.get("filters") or {}).get("conditions") or []
            if conditions:
                modes.setdefault(mode, {})[kind] = list(conditions[0].get("values") or [])
            for cond in conditions[1:]:
                if cond.get("type") == "rule" and cond.get("mode") == "none":
                    carved |= set(cond.get("values") or [])
    # Rules carved out of a ruleset's policy and not given a mode of their own are the monitor ones.
    monitor = sorted(carved - set((modes.get("comment") or {}).get("rules") or []))
    if monitor:
        modes["monitor"] = {"rules": monitor}
    rebuilt = dict((p["slug"], p) for p in managed_policies({"modes": modes}))
    same = set(rebuilt) == set(generated) and all(_comparable(rebuilt[s]) == _comparable(generated[s]) for s in rebuilt)
    if same:
        if modes:
            doc["modes"] = dict((m, modes[m]) for m in MODES if m in modes)
    else:
        warnings.append("The policies with slugs starting `%s` were changed outside this module and cannot be written as "
                        "`modes`. They are exported under `policies`; give them another slug or rewrite them as `modes` "
                        "before applying." % MANAGED_PREFIX)
        hand.extend(_policy_to_doc(generated[s]) for s in sorted(generated))
    doc["policies"] = hand
    return doc, warnings


# --------------------------------------------------------------------------
# One document <-> the three files of a policy repository
# --------------------------------------------------------------------------

# (file name, section of the document it holds; None: the comment/block file, which holds REMEDIATION_FILE_KEYS)
FILES = (("detection-code.yaml", "code"), ("detection-secrets.yaml", "secrets"), ("remediation.yaml", None))
REMEDIATION_FILE_KEYS = ("modes", "policies")


def join_documents(files):
    """``{file name: parsed content}`` -> one document. A file that is absent leaves its part unmanaged."""
    errors = []
    doc = {}
    known = [name for name, _section in FILES]
    for name in sorted(files):
        if name not in known:
            errors.append("%s is not a policy file (expected: %s)" % (name, ", ".join(known)))
    if not any(name in files for name in known):
        errors.append("no policy file found (expected one or more of: %s)" % ", ".join(known))
    for name, section in FILES:
        if name not in files:
            continue
        content = files[name]
        if content is None:
            errors.append("%s is empty: delete the file to leave that part alone, or say what you want in it" % name)
        elif not isinstance(content, dict):
            errors.append("%s must be a mapping" % name)
        elif section:
            doc[section] = content
        else:
            for key in content:
                if key in REMEDIATION_FILE_KEYS:
                    doc[key] = content[key]
                else:
                    errors.append("%s: unknown key `%s` (allowed: %s)" % (name, key, ", ".join(REMEDIATION_FILE_KEYS)))
    if errors:
        raise InputError(errors)
    return doc


def split_document(doc):
    """One document -> ``{file name: content}``, only for the parts the document has."""
    out = {}
    for name, section in FILES:
        if section:
            if section in doc:
                out[name] = doc[section]
        else:
            content = dict((key, doc[key]) for key in REMEDIATION_FILE_KEYS if key in doc)
            if content:
                out[name] = content
    return out


# --------------------------------------------------------------------------
# Reading the dry-run answer
# --------------------------------------------------------------------------

def _sets(side, key):
    return set((side or {}).get(key) or [])


def _exception_label(key, exception_type):
    return "%s %s `%s` on %s `%s`" % (exception_type, "ruleset" if key.get("rule_type") == "pack" else "rule",
                                      key.get("rule"), "tag" if "tag" in str(key.get("scope_type")) else "project",
                                      key.get("scope_target"))


def detection_changes(dry):
    """Per-rule changes from a detection dry-run. The API gives whole lists before and after."""
    out = dict((k, []) for k in ("rulesets_added", "rulesets_removed", "rules_added", "rules_removed",
                                 "disabled", "enabled", "exceptions_added", "exceptions_removed", "exceptions_changed"))
    for verb in ("creates", "updates", "deletes"):
        for entry in dry.get(verb) or []:
            before, after, key = entry.get("before"), entry.get("after"), entry.get("key") or {}
            if entry.get("kind") == "DetectionPolicyException":
                if verb == "creates":
                    out["exceptions_added"].append(_exception_label(key, (after or {}).get("exception_type")))
                elif verb == "deletes":
                    out["exceptions_removed"].append(_exception_label(key, (before or {}).get("exception_type")))
                else:
                    out["exceptions_changed"].append("%s (was %s)" % (
                        _exception_label(key, (after or {}).get("exception_type")), (before or {}).get("exception_type")))
                continue
            for kind in ("rulesets", "rules"):
                out[kind + "_added"] += sorted(_sets(after, kind) - _sets(before, kind))
                out[kind + "_removed"] += sorted(_sets(before, kind) - _sets(after, kind))
            out["disabled"] += sorted(_sets(after, "disabled") - _sets(before, "disabled"))
            out["enabled"] += sorted(_sets(before, "disabled") - _sets(after, "disabled"))
    return out


def _describe_condition(cond):
    return "%s %s [%s]" % (cond.get("type"), "is none of" if cond.get("mode") == "none" else "is any of",
                           ", ".join(cond.get("values") or []))


def _describe_policy(policy):
    filters = policy.get("filters") or {}
    joiner = " and " if filters.get("mode", "all") == "all" else " or "
    actions = ", ".join(ACTION_EXPORT.get(a.get("type"), a.get("type")) for a in policy.get("actions") or [])
    text = "%s when %s" % (actions, joiner.join(_describe_condition(c) for c in filters.get("conditions") or []))
    return text if policy.get("active", True) else text + " (inactive)"


def _policy_field_changes(before, after):
    lines = []
    for field in ("name", "active"):
        if before.get(field) != after.get(field):
            lines.append("%s: %r -> %r" % (field, before.get(field), after.get(field)))
    bf, af = before.get("filters") or {}, after.get("filters") or {}
    if bf.get("mode") != af.get("mode"):
        lines.append("match: %s -> %s" % (bf.get("mode"), af.get("mode")))
    bc = dict(((c.get("type"), c.get("mode", "any")), c) for c in bf.get("conditions") or [])
    ac = dict(((c.get("type"), c.get("mode", "any")), c) for c in af.get("conditions") or [])
    for key in sorted(set(bc) | set(ac)):
        if key not in bc:
            lines.append("condition added: " + _describe_condition(ac[key]))
        elif key not in ac:
            lines.append("condition removed: " + _describe_condition(bc[key]))
        else:
            added = sorted(_sets(ac[key], "values") - _sets(bc[key], "values"))
            removed = sorted(_sets(bc[key], "values") - _sets(ac[key], "values"))
            if added or removed:
                verb = "is none of" if key[1] == "none" else "is any of"
                lines.append("condition %s %s: %s" % (key[0], verb, ", ".join(["+" + v for v in added] + ["-" + v for v in removed])))
    ba = dict((a.get("type"), a.get("config") or {}) for a in before.get("actions") or [])
    aa = dict((a.get("type"), a.get("config") or {}) for a in after.get("actions") or [])
    for kind in sorted(set(ba) | set(aa)):
        label = ACTION_EXPORT.get(kind, kind)
        if kind not in ba:
            lines.append("action added: " + label)
        elif kind not in aa:
            lines.append("action removed: " + label)
        elif ba[kind] != aa[kind]:
            lines.append("action %s: settings changed" % label)
    return lines or ["changed (no field-level difference found)"]


def remediation_changes(dry):
    out = {"created": [], "updated": [], "deleted": []}
    for entry in dry.get("creates") or []:
        after = entry.get("after") or {}
        out["created"].append({"slug": (entry.get("key") or {}).get("slug"), "name": after.get("name"),
                               "summary": _describe_policy(after)})
    for entry in dry.get("updates") or []:
        out["updated"].append({"slug": (entry.get("key") or {}).get("slug"), "name": (entry.get("after") or {}).get("name"),
                               "fields": _policy_field_changes(entry.get("before") or {}, entry.get("after") or {})})
    for entry in dry.get("deletes") or []:
        before = entry.get("before") or {}
        out["deleted"].append({"slug": (entry.get("key") or {}).get("slug"), "name": before.get("name"),
                               "summary": _describe_policy(before)})
    return out


def count_changes(dry):
    return sum(len(dry.get(verb) or []) for verb in ("creates", "updates", "deletes"))


def render(changes):
    """Readable text for diff mode."""
    lines = []
    for product in PRODUCTS:
        change = changes.get(product)
        if not change:
            continue
        body = []
        for key, mark, label in (("rulesets_added", "+", "ruleset"), ("rulesets_removed", "-", "ruleset"),
                                 ("rules_added", "+", "rule"), ("rules_removed", "-", "rule"),
                                 ("disabled", "-", "disabled:"), ("enabled", "+", "enabled again:"),
                                 ("exceptions_added", "+", "exception:"), ("exceptions_removed", "-", "exception:"),
                                 ("exceptions_changed", "~", "exception:")):
            body += ["  %s %s %s" % (mark, label, item) for item in change.get(key) or []]
        if body:
            lines += ["%s detection policy:" % product] + body
    change = changes.get(REMEDIATION)
    if change and any(change.values()):
        lines.append("comment/block policies:")
        for item in change["created"]:
            lines.append("  + %s \"%s\": %s" % (item["slug"], item["name"], item["summary"]))
        for item in change["updated"]:
            lines.append("  ~ %s \"%s\":" % (item["slug"], item["name"]))
            lines += ["      " + field for field in item["fields"]]
        for item in change["deleted"]:
            lines.append("  - %s \"%s\": %s" % (item["slug"], item["name"], item["summary"]))
    return "\n".join(lines) + ("\n" if lines else "")


def format_validation_errors(label, errors):
    out = []
    for error in errors:
        context = error.get("context") or {}
        detail = ", ".join("%s=%s" % (k, context[k]) for k in sorted(context))
        slug = error.get("policy_slug")
        out.append("%s: %s%s %s%s" % (label, error.get("code"), " [%s]" % slug if slug else "",
                                      error.get("message", ""), " (%s)" % detail if detail else ""))
    return out


def brief_validation_errors(found):
    """One line for the failure message: each API message once, followed by the values it is about."""
    groups = []
    for label, error in found:
        context = error.get("context") or {}
        what = " ".join(str(context[k]) for k in sorted(context)) or error.get("policy_slug") or ""
        key = (label, error.get("code"), error.get("message", ""))
        for group in groups:
            if group[0] == key:
                group[1].append(what)
                break
        else:
            groups.append((key, [what]))
    return " ".join("%s: %s %s%s" % (key[0], key[1], key[2], " [%s]" % "; ".join(w for w in whats if w) if any(whats) else "")
                    for key, whats in groups)


# --------------------------------------------------------------------------
# API client
# --------------------------------------------------------------------------

def _bundle_name(label):
    return "comment/block policies" if label == REMEDIATION else "%s detection policy" % label


def _path(label):
    return REMEDIATION_PATH if label == REMEDIATION else DETECTION_PATH % label


def explain(err, label=None):
    """A person-readable sentence for an API error."""
    name = _bundle_name(label) if label else "the request"
    body = err.body
    text = body.get("error") or body.get("message") or ""
    if err.code == "PRODUCT_NOT_ENABLED":
        return "Semgrep %s is not switched on for this deployment, so its detection policy cannot be managed. " \
               "Remove the `%s` section or switch the product on. (API: %s)" % (
                   str(body.get("product") or label).capitalize(), body.get("product") or label, text)
    if err.code == "RESERVED_SLUG":
        return "The API refused the %s (HTTP %s RESERVED_SLUG): a policy in the document uses a slug that belongs to a policy " \
               "managed by Semgrep itself. Give that policy another `slug`. Nothing was written to it. (API: %s)" % (
                   name, err.status, text)
    if err.code == "STATE_VERSION_MISMATCH" or (err.status == 409 and not err.code):
        return "Version conflict on the %s: it changed on the platform after this run read it (HTTP %s %s; read version %s, " \
               "current version %s). Nothing was written to it. Review the change made on the platform, then run again." % (
                   name, err.status, err.code or "conflict", body.get("_sent_version", "?"),
                   body.get("current_state_version", "unknown"))
    if err.code == "IF_MATCH_REQUIRED" or err.status == 428:
        return "Version check refused on the %s: the API did not receive the version this run read (HTTP %s %s). " \
               "Nothing was written. A proxy may be removing the If-Match header." % (name, err.status, err.code or "")
    if err.code == "DEPLOYMENT_NOT_MIGRATED":
        return "This deployment is not on unified policies, so the Policies V2 API cannot manage it. (API: %s)" % text
    if err.status == 401:
        return "Semgrep refused the token (HTTP 401). It must be an API token of this deployment with the Web API scope. (API: %s)" % text
    if err.status == 403:
        return "Semgrep refused the request (HTTP 403). The token is wrong, lacks the Web API scope, or belongs to another " \
               "deployment. (API: %s)" % (text or "no detail given")
    if err.status == 404:
        return "Not found (HTTP 404) for %s. Check the deployment id and that the Policies V2 API is available. (API: %s)" % (err.what, text)
    if body.get("violations"):
        return "The API rejected the %s (HTTP %s): %s" % (name, err.status, "; ".join(str(v) for v in body["violations"]))
    if body.get("missing_references"):
        refs = ", ".join("%s `%s`" % (r.get("kind"), r.get("value")) for r in body["missing_references"])
        return "The API rejected the %s (HTTP %s %s): unknown %s. %s" % (name, err.status, err.code, refs, text)
    if err.status <= 0:
        return "Could not reach Semgrep for %s: %s" % (err.what, text)
    return "The API answered HTTP %s%s for %s: %s" % (err.status, " " + err.code if err.code else "", err.what, text)


class Client:
    def __init__(self, transport, deployment_id):
        self.transport = transport
        self.base = "/api/policies/v2/deployments/%d/" % int(deployment_id)

    def _call(self, method, path, body=None, headers=None):
        status, answer = self.transport(method, self.base + path, body, headers or {})
        if not 200 <= status < 300:
            raise ApiError(status, answer, "%s %s" % (method, path))
        if not isinstance(answer, dict):
            raise ApiError(status, {"error": "the answer was not a JSON object"}, "%s %s" % (method, path))
        return answer

    def read(self, label):
        answer = self._call("GET", _path(label))
        if "bundle" not in answer or not answer.get("state_version"):
            raise ApiError(200, {"error": "the answer has no bundle or no state_version"}, "GET " + _path(label))
        return answer["bundle"], answer["state_version"]

    def dry_run(self, label, bundle):
        return self._call("POST", _path(label) + ":dryRun", {"bundle": bundle})

    def write(self, label, bundle, state_version):
        try:
            return self._call("PUT", _path(label), {"bundle": bundle}, {"If-Match": state_version})
        except ApiError as err:
            err.body["_sent_version"] = state_version
            raise


# --------------------------------------------------------------------------
# Reconcile and export
# --------------------------------------------------------------------------

def _order(bundles):
    return [label for label in PRODUCTS + (REMEDIATION,) if label in bundles]


def reconcile(client, doc, check_mode=False, allow_policy_removal=False, skip_products_not_enabled=False, verify=True,
              compare_only=False):
    """Make the platform match the document, or say what would change.

    Reads every managed bundle, dry-runs the candidate, and only then writes.
    With ``compare_only`` nothing is ever written and any difference stops the run (drift check).
    Raises InputError, Stop or ApiError; returns the result dictionary.
    """
    errors = validate(doc)
    if errors:
        raise InputError(errors)
    bundles = build(doc)
    result = {"changed": False, "changes": {}, "counts": {"creates": 0, "updates": 0, "deletes": 0},
              "applied": [], "left_out": [], "state_versions": {}, "warnings": []}
    plans = []
    invalid = []
    found = []
    for label in _order(bundles):
        try:
            _current, version = client.read(label)
        except ApiError as err:
            if err.code == "PRODUCT_NOT_ENABLED":
                if skip_products_not_enabled:
                    result["left_out"].append({"bundle": label, "reason": "product not enabled"})
                    result["warnings"].append("Skipped the `%s` section: the product is not switched on." % label)
                    continue
                raise Stop(explain(err, label), bundle=label, code=err.code)
            raise Stop(explain(err, label), bundle=label, code=err.code, status=err.status)
        try:
            dry = client.dry_run(label, bundles[label])
        except ApiError as err:
            raise Stop(explain(err, label), bundle=label, code=err.code, status=err.status)
        result["state_versions"][label] = {"read": version}
        problems = dry.get("validation_errors") or []
        if problems:
            invalid += format_validation_errors(_bundle_name(label), problems)
            found += [(_bundle_name(label), problem) for problem in problems]
            continue
        if dry.get("state_version") and dry["state_version"] != version:
            raise Stop("Version conflict on the %s: it changed on the platform while this run was reading it "
                       "(read version %s, now %s). Nothing was written. Run again." % (
                           _bundle_name(label), version, dry["state_version"]), bundle=label, code="STATE_VERSION_MISMATCH")
        count = count_changes(dry)
        for verb in result["counts"]:
            result["counts"][verb] += len(dry.get(verb) or [])
        result["changes"][label] = remediation_changes(dry) if label == REMEDIATION else detection_changes(dry)
        if count:
            plans.append((label, version))
    result["diff_text"] = render(result["changes"])
    if invalid:
        raise Stop("The API reports validation errors (%d); nothing was written. %s" % (len(invalid), brief_validation_errors(found)),
                   validation_errors=invalid, diff_text=result["diff_text"])
    if compare_only:
        if plans:
            total = sum(result["counts"].values())
            raise Stop("Drift: the platform differs from the policy document in %d place(s) (%s). Nothing was written. "
                       "Either the platform was changed by hand or the document is ahead of it; the difference lists "
                       "what an apply would do." % (total, ", ".join(_bundle_name(label) for label, _version in plans)),
                       difference=result["diff_text"].splitlines(), counts=result["counts"], diff_text=result["diff_text"])
        return result
    doomed = [p for p in (result["changes"].get(REMEDIATION) or {}).get("deleted", [])
              if not str(p["slug"]).startswith(MANAGED_PREFIX)]
    if doomed and not allow_policy_removal:
        raise Stop("Stopped: %d comment/block %s on the platform but not in the policy document, and applying would delete %s: %s. "
                   "Nothing was written. Add them to the document (the export gives their definition) or set "
                   "allow_policy_removal to delete them." % (
                       len(doomed), "policy is" if len(doomed) == 1 else "policies are",
                       "it" if len(doomed) == 1 else "them",
                       ", ".join("%s (\"%s\")" % (p["slug"], p["name"]) for p in doomed)),
                   would_delete=[p["slug"] for p in doomed], difference=result["diff_text"].splitlines(),
                   diff_text=result["diff_text"])
    result["changed"] = bool(plans)
    if check_mode or not plans:
        return result
    for label, version in plans:
        try:
            answer = client.write(label, bundles[label], version)
        except ApiError as err:
            raise Stop(explain(err, label) + _already(result), bundle=label, code=err.code, status=err.status,
                       applied=result["applied"], diff_text=result["diff_text"])
        if answer.get("validation_errors"):
            raise Stop("The API refused the %s: %s%s" % (_bundle_name(label), " | ".join(
                format_validation_errors(_bundle_name(label), answer["validation_errors"])), _already(result)),
                bundle=label, applied=result["applied"], diff_text=result["diff_text"])
        result["applied"].append(label)
        result["state_versions"][label]["written"] = answer.get("state_version")
        if verify:
            try:
                after = client.dry_run(label, bundles[label])
            except ApiError as err:
                raise Stop("The %s was written but could not be checked afterwards. %s" % (_bundle_name(label), explain(err, label)),
                           bundle=label, applied=result["applied"], diff_text=result["diff_text"])
            if count_changes(after) or after.get("validation_errors"):
                raise Stop("The API accepted the %s but it still differs from the document afterwards (%d change(s) left). "
                           "Something was not stored as sent; compare with an export.%s" % (
                               _bundle_name(label), count_changes(after), _already(result)),
                           bundle=label, applied=result["applied"], diff_text=result["diff_text"])
    return result


def check_document(doc):
    """Validate the document without any API call. Raises InputError; returns what it would manage."""
    errors = validate(doc)
    if errors:
        raise InputError(errors)
    return {"changed": False, "sections": [key for key in TOP_KEYS if key in doc], "bundles": _order(build(doc))}


def _already(result):
    if not result["applied"]:
        return ""
    return " Already written in this run: %s." % ", ".join(_bundle_name(label) for label in result["applied"])


def export(client):
    """Read the platform and return it as a desired-state document."""
    detection = {}
    versions = {}
    skipped = []
    for product in PRODUCTS:
        try:
            detection[product], versions[product] = client.read(product)
        except ApiError as err:
            if err.code != "PRODUCT_NOT_ENABLED":
                raise Stop(explain(err, product), bundle=product, code=err.code, status=err.status)
            skipped.append({"bundle": product, "reason": "product not enabled"})
    try:
        remediation, versions[REMEDIATION] = client.read(REMEDIATION)
    except ApiError as err:
        raise Stop(explain(err, REMEDIATION), bundle=REMEDIATION, code=err.code, status=err.status)
    doc, warnings = to_document(detection, remediation)
    return {"changed": False, "policy": doc, "state_versions": dict((k, {"read": v}) for k, v in versions.items()),
            "left_out": skipped, "warnings": warnings}
