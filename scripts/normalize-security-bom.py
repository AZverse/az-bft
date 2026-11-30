"""Make the pinned cargo-cyclonedx output stable across checkout paths."""
# SPDX-License-Identifier: Apache-2.0

import argparse
import json
from pathlib import Path


SET_ARRAYS = {"components", "dependencies", "dependsOn", "provides", "hashes", "licenses", "properties"}


def stable_bom(document, source_root):
    uri = "path+" + source_root.resolve().as_uri()

    def canonical(value, key=""):
        if isinstance(value, str) and value.startswith("path+file:"):
            if value.startswith(uri + "/"):
                return "urn:az:cargo-workspace:" + value[len(uri) + 1:]
            if value.startswith(uri + "#"):
                return "urn:az:cargo-workspace:." + value[len(uri):]
            raise ValueError("BOM refers to a local package outside the source archive")
        if isinstance(value, dict):
            return {name: canonical(item, name) for name, item in value.items()}
        if isinstance(value, list):
            normalized = [canonical(item) for item in value]
            if key in SET_ARRAYS:
                normalized.sort(key=lambda item: json.dumps(item, sort_keys=True))
            return normalized
        return value

    if (document.get("bomFormat"), document.get("specVersion")) != ("CycloneDX", "1.5"):
        raise ValueError("expected CycloneDX 1.5")
    if not document.get("metadata", {}).get("component", {}).get("bom-ref"):
        raise ValueError("missing root BOM component")
    if not document.get("components") or not document.get("dependencies"):
        raise ValueError("empty release dependency graph")
    if "serialNumber" in document:
        raise ValueError("SOURCE_DATE_EPOCH was not honored")
    target = next(
        (item.get("value") for item in document["metadata"].get("properties", [])
         if item.get("name") == "cdx:rustc:sbom:target:triple"),
        None,
    )
    if target != "x86_64-unknown-linux-gnu":
        raise ValueError("release SBOM target mismatch")
    return canonical(document)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    document = stable_bom(json.loads(args.input.read_text(encoding="utf-8")), args.root)
    output = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if str(args.root.resolve()) in output:
        raise ValueError("local checkout path survived BOM normalization")
    with args.output.open("x", encoding="utf-8", newline="\n") as destination:
        destination.write(output)


if __name__ == "__main__":
    main()
