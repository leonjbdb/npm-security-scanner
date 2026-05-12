#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parent / "npm-supply-chain-scan.py"
SPEC = importlib.util.spec_from_file_location("npm_supply_chain_scan", SCRIPT_PATH)
scanner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(scanner)


class ManifestSpecHandlingTest(unittest.TestCase):
    def test_exact_manifest_versions_are_matchable(self):
        self.assertEqual(
            scanner.exact_manifest_spec_pair("@uipath/insights-sdk", "1.0.1"),
            ("@uipath/insights-sdk", "1.0.1"),
        )
        self.assertEqual(
            scanner.exact_manifest_spec_pair("alias-name", "npm:@uipath/insights-sdk@1.0.1"),
            ("@uipath/insights-sdk", "1.0.1"),
        )

    def test_ranges_and_non_registry_specs_are_not_matchable(self):
        cases = [
            "^1.0.1",
            "~1.0.1",
            ">=1.0.0",
            "workspace:*",
            "file:../local-package",
            "link:../local-package",
            "git+ssh://git@example.com/org/package.git",
            "github:org/package",
            "npm:@uipath/insights-sdk@^1.0.1",
        ]
        for spec in cases:
            with self.subTest(spec=spec):
                self.assertIsNone(
                    scanner.exact_manifest_spec_pair("@uipath/insights-sdk", spec)
                )


if __name__ == "__main__":
    unittest.main()
