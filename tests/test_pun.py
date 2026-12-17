from __future__ import annotations

import base64
import contextlib
import io
import pathlib
import tempfile
import unittest
import zlib

from skipper_mcp.tools import _unwrap9i as pun


def make_10g_wrapper(source: str, name: str = "hello") -> str:
    """Build a deterministic wrapper accepted by the 10g+ decoder."""
    unwrapped = source.encode("utf-8") + b"\x00"
    compressed = zlib.compress(unwrapped)
    inverse = {value: index for index, value in enumerate(pun.ORACLE_10G_CHARMAP)}
    substituted = bytes(inverse[value] for value in compressed)
    payload = base64.b64encode(b"\x00" * 20 + substituted).decode("ascii")
    header = [
        f"procedure {name} wrapped",
        "a000000",
        "1",
        *(["abcd"] * 15),
        "7",
        f"{len(unwrapped):x} {len(payload):x}",
        payload,
    ]
    return "\n".join(header) + "\n"


class IdentityTests(unittest.TestCase):
    def test_help_uses_product_name_and_description(self) -> None:
        help_text = pun._build_cli().format_help()
        self.assertTrue(help_text.startswith("usage: pun "))
        self.assertIn("PL/SQL Universal Unwrapper", help_text)

    def test_version_uses_product_name(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            pun._build_cli().parse_args(["--version"])
        self.assertEqual(f"pun {pun.__version__}\n", output.getvalue())


class Base64WrapperTests(unittest.TestCase):
    SOURCE = "procedure hello as\nbegin\n  null;\nend hello;\n"

    def test_unwraps_10g_source(self) -> None:
        output = pun.unwrap(make_10g_wrapper(self.SOURCE))
        self.assertEqual(
            "CREATE OR REPLACE " + self.SOURCE.rstrip() + "\n/\n",
            output,
        )

    def test_parses_and_validates_metadata(self) -> None:
        unit = pun.parse_base64_wrapped(make_10g_wrapper(self.SOURCE))[0]
        self.assertEqual("1", unit.db_version)
        self.assertEqual(7, unit.object_type)
        self.assertEqual(self.SOURCE, unit.source)

    def test_rename_changes_top_level_unit_and_end_label(self) -> None:
        output = pun.unwrap(
            make_10g_wrapper(self.SOURCE), rename="hello_unwrapped"
        )
        self.assertIn("PROCEDURE HELLO_UNWRAPPED AS", output.upper())
        self.assertIn("END HELLO_UNWRAPPED;", output.upper())

    def test_cli_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / "hello.plb"
            destination = root / "hello.sql"
            source.write_text(make_10g_wrapper(self.SOURCE), encoding="utf-8")
            self.assertEqual(0, pun.main([str(source), "-o", str(destination)]))
            self.assertIn(
                "CREATE OR REPLACE procedure hello",
                destination.read_text(encoding="utf-8"),
            )


class DianaUtilityTests(unittest.TestCase):
    def test_lexeme_escape_order_preserves_bind_names(self) -> None:
        self.assertEqual(":nKod", pun._decode_lexeme("::nKod"))
        self.assertEqual("a\nb", pun._decode_lexeme("a:nb"))
        self.assertEqual("::", pun._decode_lexeme("::::"))

    def test_repairs_4000_byte_export_chunks(self) -> None:
        source = b"a" * 4000 + b"b" * 4000 + b"tail"
        exported = source[:4000] + b"\n" + source[4000:8000] + b"\n" + source[8000:]
        self.assertEqual(source, pun._repair_chunked_export_bytes(exported))

    def test_rejects_non_wrapped_input(self) -> None:
        with self.assertRaisesRegex(pun.ParseError, "no CREATE OR REPLACE"):
            pun.parse_wrapped("begin null; end;")


if __name__ == "__main__":
    unittest.main()
