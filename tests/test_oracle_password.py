import os
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import oracle_password


SPARE4 = (
    "S:9DEA3FA1EDC6087AD05C7E8AE3FD179D4E93CF9BBE12100B315AB84BC247;"
    "T:7900765EBCE54DE4840EDF890A8D927BBE6608BD9E811C653FB7D1B779E647F"
    "2346923D96E4E75B5F0029CF930BA4AA3C388EF27294368EE0C20900CA96768471"
    "AE60F59B8252311BBE41EE4C5DABDBF"
)


class OraclePasswordTest(unittest.TestCase):
    def test_parser_extracts_the_same_salts_as_source_checker(self):
        parsed = oracle_password.parse_spare4(SPARE4)
        self.assertEqual(parsed["S"].salt.hex(), "be12100b315ab84bc247")
        self.assertEqual(parsed["T"].salt.hex(), "1ae60f59b8252311bbe41ee4c5dabdbf")

    def test_bundled_dictionary_finds_hr_with_both_verifiers(self):
        with patch.object(oracle_password, "CUSTOM_DICTIONARY_PATH", "/missing/dict.txt"):
            result = oracle_password.check_spare4_dictionary({"spare4": SPARE4})
        self.assertIn("Dictionary mode: bundled sample only", result)
        self.assertIn("Verifiers checked: S, T", result)
        self.assertIn("Password: hr", result)
        self.assertIn("Matching verifiers: S, T", result)

    def test_custom_dictionary_is_preferred(self):
        with tempfile.TemporaryDirectory() as directory:
            custom = os.path.join(directory, "dict.txt")
            with open(custom, "w", encoding="utf-8") as output:
                output.write("different\nhr\n")
            with patch.object(oracle_password, "CUSTOM_DICTIONARY_PATH", custom):
                result = oracle_password.check_spare4_dictionary({"spare4": SPARE4})
        self.assertIn("Dictionary mode: custom dict.txt", result)
        self.assertIn("Candidates checked: 2", result)
        self.assertIn("Password: hr", result)

    def test_t_verifier_can_be_checked_without_s_verifier(self):
        t_only = SPARE4.split(";", 1)[1]
        with patch.object(oracle_password, "CUSTOM_DICTIONARY_PATH", "/missing/dict.txt"):
            result = oracle_password.check_spare4_dictionary({"spare4": t_only})
        self.assertIn("Verifiers checked: T", result)
        self.assertIn("Password: hr", result)

    def test_reports_no_match_without_claiming_password_is_strong(self):
        with tempfile.TemporaryDirectory() as directory:
            custom = os.path.join(directory, "dict.txt")
            with open(custom, "w", encoding="utf-8") as output:
                output.write("not-the-password\n")
            with patch.object(oracle_password, "CUSTOM_DICTIONARY_PATH", custom):
                result = oracle_password.check_spare4_dictionary({"spare4": SPARE4})
        self.assertIn("Match: not found", result)
        self.assertIn("may still be weak", result)

    def test_rejects_invalid_or_unsupported_spare4(self):
        for invalid in (None, "", "S:1234", "T:1234", "H:" + "00" * 32, "broken"):
            with self.subTest(invalid=invalid), self.assertRaises(ToolError):
                oracle_password.check_spare4_dictionary({"spare4": invalid})


if __name__ == "__main__":
    unittest.main()
