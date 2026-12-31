"""Validate a capture bundle: the JSON Schema (the subset it uses) plus what a schema cannot say."""
import json
import os
import re

from . import images

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schema", "manifest-v2.schema.json")
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float)}


def _check(value, rule, root, at, errors):
    if "$ref" in rule:
        rule = root["$defs"][rule["$ref"].rsplit("/", 1)[1]]
    if "const" in rule and (value != rule["const"] or type(value) is not type(rule["const"])):
        errors.append(f"{at}: must be {rule['const']!r}")
        return
    kind = rule.get("type")
    if kind and (not isinstance(value, TYPES[kind]) or isinstance(value, bool)):
        errors.append(f"{at}: must be {kind}")
        return
    if isinstance(value, dict):
        for name in rule.get("required", []):
            if name not in value:
                errors.append(f"{at}: missing {name}")
        for name, sub in value.items():
            props = rule.get("properties", {})
            if name in props:
                _check(sub, props[name], root, f"{at}.{name}", errors)
            elif rule.get("additionalProperties") is False:
                errors.append(f"{at}: unknown field {name}")
    if isinstance(value, list):
        if len(value) < rule.get("minItems", 0):
            errors.append(f"{at}: needs at least {rule['minItems']} items")
        if len(value) > rule.get("maxItems", len(value)):
            errors.append(f"{at}: at most {rule['maxItems']} items")
        if "items" in rule:
            for i, sub in enumerate(value):
                _check(sub, rule["items"], root, f"{at}[{i}]", errors)
    if isinstance(value, str):
        if len(value) < rule.get("minLength", 0):
            errors.append(f"{at}: too short")
        if len(value) > rule.get("maxLength", len(value)):
            errors.append(f"{at}: too long")
        if "pattern" in rule and not re.fullmatch(rule["pattern"], value):
            errors.append(f"{at}: {value!r} does not match {rule['pattern']}")
    if isinstance(value, (int, float)) and "minimum" in rule and value < rule["minimum"]:
        errors.append(f"{at}: below {rule['minimum']}")


def schema_errors(manifest):
    with open(SCHEMA_PATH) as f:
        schema = json.load(f)
    errors = []
    _check(manifest, schema, schema, "manifest", errors)
    return errors


def files_of(capture):
    """A capture's images: the first view, then any scroll frames."""
    return [capture["file"]] + [f["file"] for f in capture.get("frames", [])]


def bundle_errors(directory):
    """Every problem with the bundle in `directory`; empty means it can be ingested."""
    try:
        errors = images.tree_errors(directory)  # before anything is opened
        if errors:
            return errors
        with open(os.path.join(directory, "manifest.json")) as f:
            manifest = json.load(f)
    except (OSError, ValueError) as e:
        return [f"manifest.json: {e}"]
    errors = schema_errors(manifest)
    if errors:
        return errors
    root = os.path.realpath(directory)
    declared = manifest["declared"]
    if len(set(declared)) != len(declared):
        errors.append("declared: has duplicates")
    seen = set()
    for s in manifest["screens"]:
        key = (s["id"], s["theme"])
        where = f"{s['id']} ({s['theme']})"
        if key in seen:
            errors.append(f"{where}: captured twice")
        seen.add(key)
        if s["id"].split("/")[0] != s["client"]:
            errors.append(f"{where}: id must start with its client {s['client']!r}/")
        if any(old.split("/")[0] != s["client"] for old in s.get("formerly", [])):
            errors.append(f"{where}: a former id belongs to another client")
        if s["id"] not in declared:
            errors.append(f"{where}: captured but not declared")
        for file in files_of(s) + ([s["thumb"]] if "thumb" in s else []):
            path = os.path.realpath(os.path.join(root, file))
            if ".." in file.split("/") or not path.startswith(root + os.sep):
                errors.append(f"{where}: file leaves the bundle")
                continue
            if not os.path.isfile(path) or os.path.getsize(path) == 0:
                errors.append(f"{where}: file {file} is missing or empty")
                continue
            size = images.dimensions(path)
            if not images.within_limits(size):
                errors.append(f"{where}: file {file} is not an image within {images.MAX_PIXELS} pixels")
            elif file != s.get("thumb") and list(size) != s["size"]:
                errors.append(f"{where}: file {file} is {size[0]}x{size[1]}, the manifest says {s['size']}")
        for link in s.get("links", []):
            if "to" in link and link["to"] not in declared:
                errors.append(f"{where}: link {link['label'][:40]!r} leads to undeclared {link['to']!r}")
    for d in declared:
        if ".." in d.split("/") or "." in d.split("/"):
            errors.append(f"declared {d!r}: bad path segment")
    return errors
