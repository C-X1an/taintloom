#!/usr/bin/env python3
"""Validate SARIF v2.1.0 documents against the pinned OASIS JSON Schema Draft-04
(spec/sarif-schema-2.1.0.json) using Python standard library only, plus strict
RFC 3986 URI / safe-relative-URI checks (API_SPEC.md, AC-018)."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PINNED_SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
# RFC 3986 allowed URI-reference characters (no spaces, control chars, <, >, ", etc.)
RFC3986_URI_REF_RE = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+$")


def resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"unsupported external $ref: {ref}")
    cur: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        cur = cur[part]
    return cur


def check_type(val: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(val, dict)
    if expected == "array":
        return isinstance(val, list)
    if expected == "string":
        return isinstance(val, str)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "null":
        return val is None
    return True


def validate_node(root: dict[str, Any], schema: dict[str, Any], val: Any, path: str, errors: list[str]) -> None:
    if "$ref" in schema:
        target = resolve_ref(root, schema["$ref"])
        validate_node(root, target, val, path, errors)
        return

    if "allOf" in schema:
        for sub in schema["allOf"]:
            validate_node(root, sub, val, path, errors)
    if "anyOf" in schema:
        ok = False
        for sub in schema["anyOf"]:
            sub_errs: list[str] = []
            validate_node(root, sub, val, path, sub_errs)
            if not sub_errs:
                ok = True
                break
        if not ok:
            errors.append(f"{path}: failed anyOf")
    if "oneOf" in schema:
        matches = 0
        for sub in schema["oneOf"]:
            sub_errs = []
            validate_node(root, sub, val, path, sub_errs)
            if not sub_errs:
                matches += 1
        if matches != 1:
            errors.append(f"{path}: expected 1 oneOf match, got {matches}")

    if "type" in schema:
        t = schema["type"]
        types = t if isinstance(t, list) else [t]
        if not any(check_type(val, x) for x in types):
            errors.append(f"{path}: expected type {t}, got {type(val).__name__}")
            return

    if "enum" in schema and val not in schema["enum"]:
        errors.append(f"{path}: value {val!r} not in enum {schema['enum']!r}")

    if isinstance(val, str):
        if "minLength" in schema and len(val) < schema["minLength"]:
            errors.append(f"{path}: length {len(val)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], val):
            errors.append(f"{path}: {val!r} does not match pattern {schema['pattern']!r}")
        fmt = schema.get("format")
        if fmt == "uri":
            parsed = urlsplit(val)
            if not parsed.scheme or not RFC3986_URI_REF_RE.match(val):
                errors.append(f"{path}: invalid RFC 3986 uri {val!r}")
        elif fmt == "uri-reference":
            if val != "" and not RFC3986_URI_REF_RE.match(val):
                errors.append(f"{path}: invalid RFC 3986 uri-reference {val!r}")

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if "minimum" in schema:
            if schema.get("exclusiveMinimum"):
                if val <= schema["minimum"]:
                    errors.append(f"{path}: {val} <= exclusiveMinimum {schema['minimum']}")
            elif val < schema["minimum"]:
                errors.append(f"{path}: {val} < minimum {schema['minimum']}")
        if "maximum" in schema:
            if schema.get("exclusiveMaximum"):
                if val >= schema["maximum"]:
                    errors.append(f"{path}: {val} >= exclusiveMaximum {schema['maximum']}")
            elif val > schema["maximum"]:
                errors.append(f"{path}: {val} > maximum {schema['maximum']}")

    if isinstance(val, list):
        if "minItems" in schema and len(val) < schema["minItems"]:
            errors.append(f"{path}: len {len(val)} < minItems {schema['minItems']}")
        if schema.get("uniqueItems"):
            seen = set()
            for item in val:
                key = json.dumps(item, sort_keys=True)
                if key in seen:
                    errors.append(f"{path}: duplicate item in uniqueItems array")
                    break
                seen.add(key)
        if "items" in schema and isinstance(schema["items"], dict):
            for idx, item in enumerate(val):
                validate_node(root, schema["items"], item, f"{path}[{idx}]", errors)

    if isinstance(val, dict):
        for req in schema.get("required", []):
            if req not in val:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for k, v in val.items():
            child_path = f"{path}.{k}"
            if k in props:
                validate_node(root, props[k], v, child_path, errors)
            elif addl is False:
                errors.append(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                validate_node(root, addl, v, child_path, errors)


def check_safe_artifact_uris(doc: dict[str, Any], errors: list[str]) -> None:
    """Enforce API_SPEC.md public export rule: no absolute, remote, traversal, or unencoded artifact URIs."""
    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            if "artifactLocation" in node and isinstance(node["artifactLocation"], dict):
                uri = node["artifactLocation"].get("uri", "")
                if not isinstance(uri, str) or not uri:
                    errors.append(f"{path}.artifactLocation.uri: empty")
                else:
                    if not RFC3986_URI_REF_RE.match(uri):
                        errors.append(f"{path}.artifactLocation.uri: invalid RFC 3986 URI {uri!r}")
                    if "://" in uri or uri.startswith("/") or ".." in uri.split("/") or uri.lower().startswith(("javascript:", "file:", "data:")):
                        errors.append(f"{path}.artifactLocation.uri: unsafe non-relative URI {uri!r}")
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]")
    walk(doc, "$")


def validate_sarif_file(sarif_path: Path, schema_path: Path) -> list[str]:
    schema_bytes = schema_path.read_bytes()
    actual_sha = hashlib.sha256(schema_bytes).hexdigest()
    if actual_sha != PINNED_SCHEMA_SHA256:
        raise RuntimeError(f"SARIF schema SHA-256 mismatch: got {actual_sha}, expected {PINNED_SCHEMA_SHA256}")
    schema = json.loads(schema_bytes)
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))

    errors: list[str] = []
    validate_node(schema, schema, doc, "$", errors)
    check_safe_artifact_uris(doc, errors)

    # Cross-check with third-party jsonschema library when installed in the environment.
    try:
        import jsonschema  # type: ignore
        v = jsonschema.Draft4Validator(schema, format_checker=jsonschema.FormatChecker())
        for e in v.iter_errors(doc):
            errors.append(f"jsonschema {list(e.path)}: {e.message}")
    except ImportError:
        pass
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sarif_files", nargs="+")
    ap.add_argument("--schema", default=str(Path(__file__).resolve().parents[1] / "spec/sarif-schema-2.1.0.json"))
    args = ap.parse_args()
    schema_path = Path(args.schema)
    all_ok = True
    report = []
    for f in args.sarif_files:
        p = Path(f)
        errs = validate_sarif_file(p, schema_path)
        report.append({"file": str(p), "valid": len(errs) == 0, "error_count": len(errs), "errors": errs[:20]})
        if errs:
            all_ok = False
    print(json.dumps({
        "status": "PASS" if all_ok else "FAIL",
        "schema_sha256": PINNED_SCHEMA_SHA256,
        "files": report,
    }, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
