"""Unknown keys in the project profile (issue #31).

A key the plugin does not know (at the wrong level, or misspelled) is ignored by profile.load, as it
always was, so a newer profile still loads on an older plugin. This module names such keys, with the
nearest known key, for the session-start banner, harness-doctor and harness-check:

    profilekeys.unknown(root)   # [("prodHosts", "guards.prodHosts"), ("zzz", None)]
    profilekeys.text(root)      # "unknown keys (ignored): prodHosts (did you mean guards.prodHosts?)"

The known keys come from the schema (schemas/harness-profile.schema.json: every object whose
additionalProperties is false is closed; a map such as verify.tiers takes any name), from
profile.DEFAULTS and from profile.TYPE_CHECKS. Array items with a closed object schema
(guards.hardStops, guards.protectedPaths, ...) are checked too: `guards.protectedPaths[0].reads`.
`$schema` and any key starting with `_` (a comment) are free. No profile, or one that is not a JSON
object, gives nothing here (profile.errors names a broken file). Stdlib only, Python 3.9.
"""

import difflib
import json
import os

from harness_lib import profile

SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                      "schemas", "harness-profile.schema.json")
MAX_NAMED = 5
_CACHE = {}


def _schema():
    try:
        with open(SCHEMA, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _props(node):
    """(properties, closed, map_schema) of an object schema node."""
    if not isinstance(node, dict):
        return {}, False, None
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    extra = node.get("additionalProperties")
    return props, extra is False, (extra if isinstance(extra, dict) else None)


def _known_paths(node, prefix, out):
    """Every dotted key the schema names ("a.b", items as "a[].b")."""
    props, _, extra = _props(node)
    for name, sub in props.items():
        path = prefix + name
        out.add(path)
        _known_paths(sub, path + ".", out)
        items = sub.get("items") if isinstance(sub, dict) else None
        if isinstance(items, dict):
            _known_paths(items, path + "[].", out)
    if extra is not None:
        items = extra.get("items")
        if isinstance(items, dict):
            _known_paths(items, prefix + "*[].", out)


def _defaults_paths(value, prefix, out):
    if isinstance(value, dict):
        for k, v in value.items():
            out.add(prefix + k)
            _defaults_paths(v, prefix + k + ".", out)


def known_keys(schema=None):
    out = set()
    _known_paths(schema if schema is not None else _schema(), "", out)
    _defaults_paths(profile.DEFAULTS, "", out)
    out.update(key for key, _ in profile.TYPE_CHECKS)
    return out


def _free(name):
    return name == "$schema" or name.startswith("_")


def _walk(data, node, prefix, known, found):
    props, closed, extra = _props(node)
    if not isinstance(data, dict):
        return
    for name, value in data.items():
        if not isinstance(name, str) or _free(name):
            continue
        path = prefix + name
        generic = _generic(path)
        if name in props:
            sub = props[name]
        elif extra is not None:
            sub = extra
        elif closed or generic in known or not prefix:
            if generic not in known:
                found.append(path)
                continue
            sub = None
        else:
            continue          # an open object the schema does not describe: any key
        if isinstance(value, dict) and sub is not None:
            _walk(value, sub, path + ".", known, found)
        items = sub.get("items") if isinstance(sub, dict) else None
        if isinstance(value, list) and isinstance(items, dict) and _props(items)[1]:
            for n, item in enumerate(value):
                _walk(item, items, "%s[%d]." % (path, n), known, found)


def _generic(path):
    """guards.protectedPaths[3].reads -> guards.protectedPaths[].reads"""
    out, i = [], 0
    while i < len(path):
        if path[i] == "[":
            j = path.find("]", i)
            out.append("[]")
            i = j + 1 if j > 0 else len(path)
        else:
            out.append(path[i])
            i += 1
    return "".join(out)


def _leaf(path):
    return path.rsplit(".", 1)[-1]


def suggest(path, known):
    """The nearest known key for an unknown dotted key, or None."""
    generic = _generic(path)
    parent = generic.rsplit(".", 1)[0] + "." if "." in generic else ""
    leaf = _leaf(generic)
    named = sorted((k for k in known if "*" not in k), key=lambda k: (k.count("."), len(k), k))
    same = [k for k in named if _leaf(k).lower() == leaf.lower() and k != generic]
    if same:
        return same[0]
    siblings = [k for k in named if k.startswith(parent) and "." not in k[len(parent):]] if parent else \
        [k for k in named if "." not in k and "[" not in k]
    close = difflib.get_close_matches(leaf, [_leaf(k) for k in siblings], n=1, cutoff=0.75)
    if close:
        return next(k for k in siblings if _leaf(k) == close[0])
    leaves = {}
    for k in named:
        leaves.setdefault(_leaf(k), k)
    close = difflib.get_close_matches(leaf, list(leaves), n=1, cutoff=0.85)
    return leaves[close[0]] if close else None


def unknown(root):
    """[(dotted key, nearest known key or None)] for the profile file at root, in file order."""
    if root in _CACHE:
        return _CACHE[root]
    out = []
    try:
        with open(profile.path(root), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict):
        schema = _schema()
        known = known_keys(schema)
        found = []
        _walk(data, schema, "", known, found)
        out = [(p, suggest(p, known)) for p in found]
    _CACHE[root] = out
    return out


def text(root):
    """One line naming the unknown keys (at most MAX_NAMED), or ""."""
    found = unknown(root)
    if not found:
        return ""
    parts = ["%s (did you mean %s?)" % (k, s) if s else k for k, s in found[:MAX_NAMED]]
    more = " and %d more" % (len(found) - MAX_NAMED) if len(found) > MAX_NAMED else ""
    return "unknown key%s (ignored): %s%s" % ("" if len(found) == 1 else "s", ", ".join(parts), more)
