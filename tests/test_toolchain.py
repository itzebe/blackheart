"""Tests for the verified tool registry (state machine + no fake success)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart.models import (  # noqa: E402
    TOOL_FUNCTIONALLY_VERIFIED,
    TOOL_MISSING,
    TOOL_UNSUPPORTED,
)
from blackheart.toolchain import verify_all, verify_tool  # noqa: E402


class ToolchainTests(unittest.TestCase):
    def test_missing_binary_is_missing_not_verified(self):
        row = verify_tool({"name": "definitely-not-a-real-tool-xyz", "binary": "definitely-not-real"})
        self.assertEqual(row["state"], TOOL_MISSING)

    def test_functional_verify_requires_expected_output(self):
        # python3 exists and --version prints "Python"
        row = verify_tool(
            {
                "name": "python3",
                "binary": "python3",
                "version_cmd": "python3 --version",
                "verify_cmd": "python3 --version",
                "verify_expect": "Python",
            }
        )
        self.assertEqual(row["state"], TOOL_FUNCTIONALLY_VERIFIED)

    def test_functional_verify_fails_when_output_unexpected(self):
        row = verify_tool(
            {
                "name": "python3",
                "binary": "python3",
                "version_cmd": "python3 --version",
                "verify_cmd": "python3 --version",
                "verify_expect": "THIS-STRING-IS-NOT-IN-OUTPUT",
            }
        )
        self.assertNotEqual(row["state"], TOOL_FUNCTIONALLY_VERIFIED)

    def test_paid_tool_is_unsupported(self):
        row = verify_tool({"name": "paid-tool", "binary": "sh", "paid": True})
        self.assertEqual(row["state"], TOOL_UNSUPPORTED)

    def test_verify_all_reports_summary(self):
        report = verify_all()
        self.assertIn("tools", report)
        self.assertIn("summary", report)
        self.assertEqual(sum(report["summary"].values()), len(report["tools"]))


if __name__ == "__main__":
    unittest.main()
