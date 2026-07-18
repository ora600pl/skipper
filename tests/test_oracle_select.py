import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_select import _reads_user_table, _validate_select


class OracleSelectTest(unittest.TestCase):
    def test_accepts_select_with_comments_and_trailing_semicolon(self):
        query = "/* diagnostic */\nSELECT 'a;b' AS value FROM dual;"
        self.assertEqual(
            _validate_select(query),
            "/* diagnostic */\nSELECT 'a;b' AS value FROM dual",
        )

    def test_accepts_cte_and_oracle_q_quoted_literal(self):
        query = "with q as (select q'[a'b;c]' value from dual) select * from q;"
        self.assertEqual(_validate_select(query), query[:-1])

    def test_rejects_non_select_statements(self):
        for query in ("delete from t", "update t set value = 1"):
            with self.subTest(query=query), self.assertRaises(ToolError):
                _validate_select(query)

    def test_rejects_multiple_statements(self):
        with self.assertRaises(ToolError):
            _validate_select("select 1 from dual; delete from t")

    def test_rejects_sqlplus_commands(self):
        for query in ("select 1 from dual\nhost id", "select 1 from dual\n/", "select 1 from dual\n@evil.sql"):
            with self.subTest(query=query), self.assertRaises(ToolError):
                _validate_select(query)

    def test_detects_real_user_table_references_only(self):
        for query in (
            "select name, spare4 from user$",
            "select u.name from sys.user$ u",
            "with u as (select * from SYS . USER$) select * from u",
        ):
            with self.subTest(query=query):
                self.assertTrue(_reads_user_table(query))
        for query in (
            "select 'USER$' from dual",
            "select 1 from dual -- USER$",
            "select * from user_tables",
        ):
            with self.subTest(query=query):
                self.assertFalse(_reads_user_table(query))


if __name__ == "__main__":
    unittest.main()
