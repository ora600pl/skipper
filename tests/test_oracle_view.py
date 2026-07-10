import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_view import _decode_output, find_view_definition
from skipper_mcp.tools.oracle_structure import _pattern_candidates


class OracleViewTest(unittest.TestCase):
    def test_decode_sqlplus_output(self):
        raw = b"\nSQL>\r\nselect a from dual\r\n\r\n"
        self.assertEqual(_decode_output(raw), "select a from dual")

    def test_length_prefix_can_detect_truncation(self):
        raw = _decode_output(b"2217\nselect a from dual\n")
        lines = raw.splitlines()
        expected = int(lines.pop(0))
        self.assertEqual(expected, 2217)
        self.assertLess(len("\n".join(lines)), expected)

    def test_rejects_sql_injection_in_view_name(self):
        with self.assertRaises(ToolError):
            find_view_definition({"view_name": "GV$SQL' UNION SELECT password FROM dba_users--"})

    def test_structure_anchors_encode_addresses_as_hex(self):
        anchors = _pattern_candidates(
            {"KGLNAOBJ": "select 'dupa' from dual", "KGLHDADR": "0000000108812338"},
            "select 'dupa' from dual",
        )
        self.assertEqual(anchors[0]["kind"], "string")
        self.assertEqual(anchors[1]["kind"], "hex")


if __name__ == "__main__":
    unittest.main()
