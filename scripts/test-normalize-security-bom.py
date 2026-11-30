# SPDX-License-Identifier: Apache-2.0
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    "normalize_security_bom", Path(__file__).with_name("normalize-security-bom.py")
)
normalizer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(normalizer)


def bom(root):
    ref = "path+" + root.resolve().as_uri() + "/crates/demo#0.1.0"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"bom-ref": ref},
            "properties": [
                {"name": "cdx:rustc:sbom:target:triple", "value": "x86_64-unknown-linux-gnu"}
            ]
        },
        "components": [{"bom-ref": "b"}, {"bom-ref": "a"}],
        "dependencies": [{"ref": ref, "dependsOn": ["b", "a"]}],
    }


class NormalizeSecurityBomTest(unittest.TestCase):
    def test_hostname_checkout_and_collection_order_do_not_change_bom_identity(self):
        first = Path("/example/checkout one")
        second = Path("/different/checkout")
        a = bom(first)
        b = bom(second)
        b["components"].reverse()
        b["dependencies"][0]["dependsOn"].reverse()
        normalized = normalizer.stable_bom(a, first)
        self.assertEqual(normalized, normalizer.stable_bom(b, second))
        self.assertEqual(
            normalized["metadata"]["component"]["bom-ref"],
            "urn:az:cargo-workspace:crates/demo#0.1.0",
        )
        self.assertEqual(
            normalized["metadata"]["component"]["bom-ref"],
            normalized["dependencies"][0]["ref"],
        )

    def test_ref_outside_checkout_is_refused(self):
        root = Path("/example/checkout")
        document = bom(root)
        document["dependencies"][0]["ref"] = "path+" + root.with_name("checkout-leak").as_uri()
        with self.assertRaisesRegex(ValueError, "outside the source archive"):
            normalizer.stable_bom(document, root)

    def test_empty_wrong_target_or_randomized_bom_is_refused(self):
        root = Path("/example/checkout")
        mutations = {
            "missing components": lambda doc: doc.pop("components"),
            "missing graph": lambda doc: doc.pop("dependencies"),
            "wrong target": lambda doc: doc["metadata"]["properties"][0].update({"value": "wrong"}),
            "random serial": lambda doc: doc.update({"serialNumber": "random"}),
        }
        for name, mutate in mutations.items():
            document = copy.deepcopy(bom(root))
            mutate(document)
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalizer.stable_bom(document, root)


if __name__ == "__main__":
    unittest.main()
