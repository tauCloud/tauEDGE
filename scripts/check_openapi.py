#!/usr/bin/env python3
"""Validate the REST contract, the examples and the documented HMAC vector (openapi-spec-validator 0.7.2)."""

import hashlib
import hmac
import json
import re
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from openapi_spec_validator import validate


ROOT = Path(__file__).resolve().parents[1]


def examples(node):
    if isinstance(node, dict):
        if "example" in node and "schema" in node:
            yield node["schema"], node["example"]
        for value in node.values():
            yield from examples(value)
    elif isinstance(node, list):
        for item in node:
            yield from examples(item)


def check(name, guide_examples=()):
    api = yaml.safe_load((ROOT / "api" / name).read_text(encoding="utf-8"))
    validate(api)
    validator = Draft202012Validator(api)
    cases = list(examples(api))
    for kind, example in guide_examples:
        cases.append((api["components"]["schemas"][kind], json.loads(example)))
    for schema, example in cases:
        validator.evolve(schema=schema).validate(example)

    description = api["components"]["securitySchemes"]["RequestHmac"]["description"]
    key = re.search(r"Example signing input for the ASCII key (\S+)", description)
    if not key:
        raise ValueError("missing signing example key")
    lines = re.findall(r"^    (\S+)$", description[key.end():], re.MULTILINE)
    if len(lines) != 6 or lines[0] != "GET" or lines[4] != hashlib.sha256(b"").hexdigest():
        raise ValueError("expected a five-line signing example for an empty GET and a signature")
    signature = hmac.new(key[1].encode("ascii"), "\n".join(lines[:5]).encode("ascii"), "sha256").hexdigest()
    if not hmac.compare_digest(signature, lines[5]):
        raise ValueError("incorrect example X-Tau-Signature")
    print(f"PASS {name} OpenAPI {api['openapi']}, {len(cases)} examples and HMAC vector")


def main():
    guide = (ROOT / "docs/CONTROL.md").read_text(encoding="utf-8")
    samples = re.findall(r"```json\n(.*?)\n```", guide, re.DOTALL)
    if len(samples) != 2:
        raise ValueError("expected full and incremental policy examples in docs/CONTROL.md")
    check("openapi.yaml", zip(("Policy", "PolicyUpdate"), samples))
    check("management.yaml")


if __name__ == "__main__":
    main()
