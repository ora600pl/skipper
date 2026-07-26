import json
import os
import tempfile
import unittest
from unittest import mock

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import _unwrap9i
from skipper_mcp.tools.oracle_unwrap import unwrap_plsql


MODERN_WRAPPED = """CREATE OR REPLACE  FUNCTION teste wrapped
a000000
1
abcd
69
2e
1b
7d
4294967295
8
51
9
3
7
1c
1f
1
0
8
3d 71
m9n4KQ8rT+C9b7lU4HcO3pDzsUMwg8eZgcfLCNL+XhahYtGhXOfAsr2ym16lmYEywLIJpXSL
wMAy/tKGCamhBKPHvpK+FkZTOQdTo4KmpqsCL3g=
/
"""

EXPECTED_MODERN = """CREATE OR REPLACE FUNCTION teste RETURN NUMBER IS
BEGIN
  RETURN 1;
END TESTE;
/
"""


class OracleUnwrapTest(unittest.TestCase):
    def test_auto_detects_and_decodes_modern_wrapped_function(self):
        result = json.loads(unwrap_plsql({"source": MODERN_WRAPPED}))
        self.assertEqual(result["format"], "oracle_10g_plus_base64")
        self.assertEqual(result["unit_count"], 1)
        self.assertEqual(result["unwrapped_source"], EXPECTED_MODERN)
        self.assertEqual(result["units"][0]["declared_unwrapped_bytes"], 61)
        self.assertEqual(result["units"][0]["decoded_unwrapped_bytes"], 61)
        self.assertEqual(result["units"][0]["warnings"], [])

    def test_reads_a_file_and_decodes_multiple_units(self):
        second = MODERN_WRAPPED.replace("FUNCTION teste", "FUNCTION other", 1)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "wrapped.plb")
            with open(path, "w", encoding="utf-8") as output:
                output.write(MODERN_WRAPPED + second)
            result = json.loads(unwrap_plsql({
                "path": path,
                "format": "10g+",
            }))
        self.assertEqual(result["unit_count"], 2)
        self.assertEqual(result["input"]["kind"], "file")
        self.assertEqual(result["input"]["path"], path)
        self.assertEqual(result["unwrapped_source"].count("CREATE OR REPLACE"), 2)

    def test_rejects_ambiguous_input_format_and_corrupt_payload(self):
        with self.assertRaisesRegex(ToolError, "exactly one"):
            unwrap_plsql({})
        with self.assertRaisesRegex(ToolError, "exactly one"):
            unwrap_plsql({"source": MODERN_WRAPPED, "path": "/tmp/x"})
        with self.assertRaisesRegex(ToolError, "does not match"):
            unwrap_plsql({"source": MODERN_WRAPPED, "format": "9i"})
        with self.assertRaisesRegex(ToolError, "Base64"):
            unwrap_plsql({
                "source": MODERN_WRAPPED.replace("m9n4", "m9n!"),
            })

    def test_9i_route_uses_strict_or_best_effort_renderer(self):
        source = "CREATE OR REPLACE PACKAGE p wrapped\n9200000\n"
        unit = mock.Mock(
            declaration="CREATE OR REPLACE PACKAGE p wrapped",
            start_line=1,
            end_line=20,
            lexicon=["P"],
            parts=([0, 1], [], [], [], [], []),
        )
        with (
            mock.patch.object(_unwrap9i, "parse_wrapped", return_value=[unit]),
            mock.patch.object(
                _unwrap9i, "unwrap_unit", return_value="CREATE PACKAGE p AS END;\n/"
            ) as render,
        ):
            result = json.loads(unwrap_plsql({
                "source": source,
                "best_effort": True,
            }))
        render.assert_called_once_with(unit, strict=False)
        self.assertEqual(result["format"], "oracle_9i_diana")
        self.assertEqual(result["units"][0]["diana_nodes"], 2)

    def test_9i_lexeme_escape_order_is_preserved_by_port(self):
        self.assertEqual(_unwrap9i._decode_lexeme("::nKod"), ":nKod")
        self.assertEqual(_unwrap9i._decode_lexeme("a:nb"), "a\nb")


if __name__ == "__main__":
    unittest.main()
