#!/usr/bin/env python3
"""PUN — PL/SQL Universal Unwrapper.

PUN reconstructs Oracle 7/8/9i DIANA/IDL serialization and Oracle 10g+
Base64/substitution/zlib wrapped source without a database connection.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import collections
import dataclasses
import pathlib
import re
import statistics
import sys
import zlib
from typing import Sequence


__version__ = "0.2.0"


NODE_NAMES = (
    "D_ABORT D_ACCEPT D_ACCESS D_ADDRES D_AGGREG D_ALIGNM D_ALL D_ALLOCA "
    "D_ALTERN D_AND_TH D_APPLY D_ARRAY D_ASSIGN D_ASSOC D_ATTRIB D_BINARY "
    "D_BLOCK D_BOX D_C_ATTR D_CASE D_CODE D_COMP_R D_COMP_U D_COMPIL "
    "D_COND_C D_COND_E D_CONSTA D_CONSTR D_CONTEX D_CONVER D_D_AGGR D_D_VAR "
    "D_DECL D_DEF_CH D_DEF_OP D_DEFERR D_DELAY D_DERIVE D_ENTRY D_ENTRY_ "
    "D_ERROR D_EXCEPT D_EXIT D_F_ D_F_BODY D_F_CALL D_F_DECL D_F_DSCR "
    "D_F_FIXE D_F_FLOA D_F_INTE D_F_SPEC D_FIXED D_FLOAT D_FOR D_FORM "
    "D_FORM_C D_GENERI D_GOTO D_IF D_IN D_IN_OP D_IN_OUT D_INDEX D_INDEXE "
    "D_INNER_ D_INSTAN D_INTEGE D_L_PRIV D_LABELE D_LOOP D_MEMBER D_NAMED "
    "D_NAMED_ D_NO_DEF D_NOT_IN D_NULL_A D_NULL_C D_NULL_S D_NUMBER "
    "D_NUMERI D_OR_ELS D_OTHERS D_OUT D_P_ D_P_BODY D_P_CALL D_P_DECL "
    "D_P_SPEC D_PARENT D_PARM_C D_PARM_F D_PRAGMA D_PRIVAT D_QUALIF D_R_ "
    "D_R_REP D_RAISE D_RANGE D_RENAME D_RETURN D_REVERS D_S_ D_S_BODY "
    "D_S_CLAU D_S_DECL D_S_ED D_SIMPLE D_SLICE D_STRING D_STUB D_SUBTYP "
    "D_SUBUNI D_T_BODY D_T_DECL D_T_SPEC D_TERMIN D_TIMED_ D_TYPE D_U_FIXE "
    "D_U_INTE D_U_REAL D_USE D_USED_B D_USED_C D_USED_O D_V_ D_V_PART D_VAR "
    "D_WHILE D_WITH DI_ARGUM DI_ATTR_ DI_COMP_ DI_CONST DI_DSCRM DI_ENTRY "
    "DI_ENUM DI_EXCEP DI_FORM DI_FUNCT DI_GENER DI_IN DI_IN_OU DI_ITERA "
    "DI_L_PRI DI_LABEL DI_NAMED DI_NUMBE DI_OUT DI_PACKA DI_PRAGM DI_PRIVA "
    "DI_PROC DI_SUBTY DI_TASK_ DI_TYPE DI_U_ALY DI_U_BLT DI_U_NAM DI_U_OBJ "
    "DI_USER DI_VAR DS_ALTER DS_APPLY DS_CHOIC DS_COMP_ DS_D_RAN DS_D_VAR "
    "DS_DECL DS_ENUM_ DS_EXP DS_FORUP DS_G_ASS DS_G_PAR DS_ID DS_ITEM DS_NAME "
    "DS_P_ASS DS_PARAM DS_PRAGM DS_SELEC DS_STM DS_UPDNW Q_ALIAS_ Q_AT_STM "
    "Q_BINARY Q_BIND Q_C_BODY Q_C_CALL Q_C_DECL Q_CHAR Q_CLOSE_ Q_CLUSTE "
    "Q_COMMIT Q_COMMNT Q_CONNEC Q_CREATE Q_CURREN Q_CURSOR Q_DATABA Q_DATE "
    "Q_DB_COM Q_DECIMA Q_DELETE Q_DICTIO Q_DROP_S Q_EXP Q_EXPR_S Q_F_CALL "
    "Q_FETCH_ Q_FLOAT Q_FRCTRN Q_GENSQL Q_INSERT Q_LEVEL Q_LINK Q_LOCK_T "
    "Q_LONG_V Q_NUMBER Q_OPEN_S Q_ORDER_ Q_RLLBCK Q_ROLLBA Q_ROWNUM Q_S_TYPE "
    "Q_SAVEPO Q_SCHEMA Q_SELECT Q_SEQUE Q_SET_CL Q_SMALLI Q_SQL_ST Q_STATEM "
    "Q_SUBQUE Q_SYNON Q_TABLE Q_TBL_EX Q_UPDATE Q_VAR Q_VARCHA Q_VIEW "
    "QI_BIND_ QI_CURSO QI_DATAB QI_SCHEM QI_TABLE QS_AGGR QS_SET_C D_ADT_BODY "
    "D_ADT_SPEC D_CHARSET_SPEC D_EXT_TYPE D_EXTERNAL D_LIBRARY D_S_PT D_T_PTR "
    "D_T_REF D_X_CODE D_X_CTX D_X_FRML D_X_NAME D_X_RETN D_X_STAT DI_LIBRARY "
    "DS_X_PARM Q_BAD_TYPE Q_BFILE Q_BLOB Q_CFILE Q_CLOB Q_RTNING D_FORALL "
    "D_IN_BIND D_IN_OUT_BIND D_OUT_BIND D_S_OPER D_X_NAMED_RESULT "
    "D_X_NAMED_TYPE DI_BULK_ITER DI_OPSP DS_USING_BIND Q_BULK Q_DOPEN_STM "
    "Q_DSQL_ST Q_EXEC_IMMEDIATE D_PERCENT D_SAMPLE D_ALT_TYPE D_ALTERN_EXP "
    "D_AN_ALTER D_CASE_EXP D_COALESCE D_ELAB D_IMPL_BODY D_NULLIF D_PIPE "
    "D_SQL_STMT D_SUBPROG_PROP VTABLE_ENTRY"
).split()


# Oracle 10g and newer wrappers use this fixed byte substitution after Base64
# encoding.  The table is public and is intentionally kept here so the tool
# remains fully offline (see NOTICE for attribution).
ORACLE_10G_CHARMAP = bytes(
    (
        0x3D, 0x65, 0x85, 0xB3, 0x18, 0xDB, 0xE2, 0x87,
        0xF1, 0x52, 0xAB, 0x63, 0x4B, 0xB5, 0xA0, 0x5F,
        0x7D, 0x68, 0x7B, 0x9B, 0x24, 0xC2, 0x28, 0x67,
        0x8A, 0xDE, 0xA4, 0x26, 0x1E, 0x03, 0xEB, 0x17,
        0x6F, 0x34, 0x3E, 0x7A, 0x3F, 0xD2, 0xA9, 0x6A,
        0x0F, 0xE9, 0x35, 0x56, 0x1F, 0xB1, 0x4D, 0x10,
        0x78, 0xD9, 0x75, 0xF6, 0xBC, 0x41, 0x04, 0x81,
        0x61, 0x06, 0xF9, 0xAD, 0xD6, 0xD5, 0x29, 0x7E,
        0x86, 0x9E, 0x79, 0xE5, 0x05, 0xBA, 0x84, 0xCC,
        0x6E, 0x27, 0x8E, 0xB0, 0x5D, 0xA8, 0xF3, 0x9F,
        0xD0, 0xA2, 0x71, 0xB8, 0x58, 0xDD, 0x2C, 0x38,
        0x99, 0x4C, 0x48, 0x07, 0x55, 0xE4, 0x53, 0x8C,
        0x46, 0xB6, 0x2D, 0xA5, 0xAF, 0x32, 0x22, 0x40,
        0xDC, 0x50, 0xC3, 0xA1, 0x25, 0x8B, 0x9C, 0x16,
        0x60, 0x5C, 0xCF, 0xFD, 0x0C, 0x98, 0x1C, 0xD4,
        0x37, 0x6D, 0x3C, 0x3A, 0x30, 0xE8, 0x6C, 0x31,
        0x47, 0xF5, 0x33, 0xDA, 0x43, 0xC8, 0xE3, 0x5E,
        0x19, 0x94, 0xEC, 0xE6, 0xA3, 0x95, 0x14, 0xE0,
        0x9D, 0x64, 0xFA, 0x59, 0x15, 0xC5, 0x2F, 0xCA,
        0xBB, 0x0B, 0xDF, 0xF2, 0x97, 0xBF, 0x0A, 0x76,
        0xB4, 0x49, 0x44, 0x5A, 0x1D, 0xF0, 0x00, 0x96,
        0x21, 0x80, 0x7F, 0x1A, 0x82, 0x39, 0x4F, 0xC1,
        0xA7, 0xD7, 0x0D, 0xD1, 0xD8, 0xFF, 0x13, 0x93,
        0x70, 0xEE, 0x5B, 0xEF, 0xBE, 0x09, 0xB9, 0x77,
        0x72, 0xE7, 0xB2, 0x54, 0xB7, 0x2A, 0xC7, 0x73,
        0x90, 0x66, 0x20, 0x0E, 0x51, 0xED, 0xF8, 0x7C,
        0x8F, 0x2E, 0xF4, 0x12, 0xC6, 0x2B, 0x83, 0xCD,
        0xAC, 0xCB, 0x3B, 0xC4, 0x4E, 0xC0, 0x69, 0x36,
        0x62, 0x02, 0xAE, 0x88, 0xFC, 0xAA, 0x42, 0x08,
        0xA6, 0x45, 0x57, 0xD3, 0x9A, 0xBD, 0xE1, 0x23,
        0x8D, 0x92, 0x4A, 0x11, 0x89, 0x74, 0x6B, 0x91,
        0xFB, 0xFE, 0xC9, 0x01, 0xEA, 0x1B, 0xF7, 0xCE,
    )
)


class ParseError(ValueError):
    """Raised when input is not a consistent Oracle 9i wrapped unit."""


@dataclasses.dataclass(frozen=True)
class DianaNode:
    unit: "WrappedUnit"
    index: int

    @property
    def kind(self) -> int:
        return self.unit.parts[0][self.index]

    @property
    def name(self) -> str:
        if 1 <= self.kind <= len(NODE_NAMES):
            return NODE_NAMES[self.kind - 1]
        return f"UNKNOWN_{self.kind}"

    @property
    def column(self) -> int:
        return self.unit.parts[2][self.index]

    @property
    def line(self) -> int:
        return self.unit.parts[3][self.index]

    def attr(self, sequence: int = 0) -> int:
        offset = self.unit.parts[1][self.index] + sequence
        attrs = self.unit.parts[4]
        return attrs[offset] if 0 <= offset < len(attrs) else 0

    def child(self, sequence: int = 0) -> "DianaNode | None":
        index = self.attr(sequence)
        if index == 0 or index >= len(self.unit.parts[0]):
            return None
        return DianaNode(self.unit, index)

    def lexeme(self, sequence: int = 0) -> str | None:
        index = self.attr(sequence)
        if 1 <= index <= len(self.unit.lexicon):
            return self.unit.lexicon[index - 1]
        return None

    def list_values(self, sequence: int = 0) -> list[int]:
        offset = self.attr(sequence)
        pool = self.unit.parts[5]
        if offset <= 0 or offset >= len(pool):
            return []
        length = pool[offset]
        end = offset + 1 + length
        if end > len(pool):
            raise ParseError(
                f"{self.name}@{self.index}: list overruns part 6 "
                f"({offset}+1+{length}>{len(pool)})"
            )
        return pool[offset + 1 : end]

    def list_nodes(self, sequence: int = 0) -> list["DianaNode"]:
        return [
            DianaNode(self.unit, index)
            for index in self.list_values(sequence)
            if 0 < index < len(self.unit.parts[0])
        ]


@dataclasses.dataclass(frozen=True)
class WrappedUnit:
    declaration: str
    version: str
    lexicon: list[str]
    parts: tuple[list[int], ...]
    start_line: int
    end_line: int

    @property
    def root(self) -> DianaNode:
        nodes = self.parts[0]
        if len(nodes) < 2:
            raise ParseError("DIANA node section is empty")
        root_index = len(nodes) - 2
        root = DianaNode(self, root_index)
        if root.name != "D_COMP_U":
            raise ParseError(
                f"expected D_COMP_U at {root_index}, found {root.name}"
            )
        return root

    def node(self, index: int) -> DianaNode:
        if not 0 <= index < len(self.parts[0]):
            raise IndexError(index)
        return DianaNode(self, index)

    def node_histogram(self) -> collections.Counter[str]:
        return collections.Counter(
            DianaNode(self, index).name for index in range(1, len(self.parts[0]))
        )


@dataclasses.dataclass(frozen=True)
class Base64WrappedUnit:
    declaration: str
    db_version: str
    object_type: int
    unwrapped_length: int
    wrapped_length: int
    source: str
    start_line: int
    end_line: int


class UnwrapError(RuntimeError):
    """Raised when a parsed DIANA construct cannot be rendered."""


class DianaRenderer:
    """Render the DIANA subset used by ordinary PL/SQL packages."""

    _INFIX = {
        "+",
        "-",
        "*",
        "/",
        "=",
        "!=",
        "<>",
        "<",
        ">",
        "<=",
        ">=",
        "LIKE",
        "NOT LIKE",
        "||",
        "AND",
        "OR",
    }

    def __init__(self, unit: WrappedUnit, *, strict: bool = True):
        self.unit = unit
        self.strict = strict
        self.unsupported: collections.Counter[str] = collections.Counter()

    @staticmethod
    def _indent(lines: list[str], level: int = 1) -> list[str]:
        prefix = "  " * level
        return [prefix + line if line else "" for line in lines]

    def _unknown(self, node: DianaNode, context: str) -> str:
        key = f"{node.name}:{context}"
        self.unsupported[key] += 1
        message = (
            f"unsupported {node.name}@{node.index} at "
            f"{node.line}:{node.column} in {context}"
        )
        if self.strict:
            raise UnwrapError(message)
        return f"/* {message} */"

    def _child_expr(self, node: DianaNode, sequence: int) -> str:
        child = node.child(sequence)
        return self.expr(child) if child else ""

    def _list_expr(
        self, node: DianaNode, sequence: int = 0, separator: str = ", "
    ) -> str:
        return separator.join(self.expr(child) for child in node.list_nodes(sequence))

    @staticmethod
    def _quote_string(value: str) -> str:
        return "'" + value.replace("'", "''") + "'"

    def expr(self, node: DianaNode | None) -> str:
        if node is None:
            return ""
        name = node.name

        if name in {
            "DI_ARGUM",
            "DI_CONST",
            "DI_EXCEP",
            "DI_FUNCT",
            "DI_IN",
            "DI_IN_OU",
            "DI_ITERA",
            "DI_OUT",
            "DI_PACKA",
            "DI_PROC",
            "DI_TYPE",
            "DI_U_BLT",
            "DI_U_NAM",
            "DI_VAR",
            "D_USED_O",
        }:
            return node.lexeme() or ""
        if name == "D_NUMERI":
            return node.lexeme() or "0"
        if name == "D_STRING":
            return self._quote_string(node.lexeme() or "")
        if name in {"D_NULL_A", "D_NULL_C"}:
            return "NULL"
        if name == "D_ALL":
            return "*"
        if name in {
            "DS_APPLY",
            "DS_EXP",
            "DS_ID",
            "DS_NAME",
            "DS_PARAM",
            "DS_P_ASS",
        }:
            return self._list_expr(node)
        if name == "D_CONSTR":
            base = self._child_expr(node, 0)
            args = node.child(1)
            return base + (f"({self.expr(args)})" if args and args.list_values() else "")
        if name == "D_S_ED":
            return f"{self._child_expr(node, 0)}.{self._child_expr(node, 1)}"
        if name == "D_ATTRIB":
            return f"{self._child_expr(node, 0)}%{self._child_expr(node, 1)}"
        if name == "D_APPLY":
            return f"{self._child_expr(node, 0)}({self._child_expr(node, 1)})"
        if name == "D_ASSIGN":
            return f"{self._child_expr(node, 0)} := {self._child_expr(node, 1)}"
        if name == "D_BINARY":
            return (
                f"{self._child_expr(node, 0)} "
                f"{self._child_expr(node, 1)} "
                f"{self._child_expr(node, 2)}"
            ).strip()
        if name == "D_PARENT":
            return f"({self._child_expr(node, 0)})"
        if name == "D_RANGE":
            return f"{self._child_expr(node, 0)}..{self._child_expr(node, 1)}"
        if name == "D_AGGREG":
            return self._list_expr(node)
        if name == "D_INDEX":
            return f" INDEX BY {self._child_expr(node, 0)}"
        if name == "D_ARRAY":
            ranges = node.child(0)
            range_nodes = ranges.list_nodes() if ranges else []
            element_type = self._child_expr(node, 1)
            if node.attr(4) == 2:
                size = ""
                if range_nodes:
                    range_node = range_nodes[0]
                    size = (
                        self._child_expr(range_node, 1)
                        if range_node.name == "D_RANGE"
                        else self.expr(range_node)
                    )
                return f"VARRAY({size}) OF {element_type}"
            indexes = "".join(self.expr(item) for item in range_nodes)
            return f"TABLE OF {element_type}{indexes}"
        if name == "D_R_":
            fields = []
            for field in node.list_nodes():
                rendered = self.declaration(field)
                fields.extend(line.rstrip(";") for line in rendered if line)
            if not fields:
                return "RECORD ()"
            return "RECORD (\n" + ",\n".join(
                "  " + field for field in fields
            ) + "\n)"
        if name in {"D_VAR", "D_CONSTA"}:
            identifiers = self._child_expr(node, 0)
            constant = " CONSTANT" if name == "D_CONSTA" else ""
            text = f"{identifiers}{constant} {self._child_expr(node, 1)}"
            default = node.child(2)
            pool_offset = node.attr(2)
            if (
                default
                and 0 < pool_offset < len(node.unit.parts[5])
                and node.unit.parts[5][pool_offset]
            ):
                text += f" := {self.expr(default)}"
            return text
        if name == "D_ASSOC":
            return f"{self._child_expr(node, 0)} => {self._child_expr(node, 1)}"
        if name == "D_IN_BIND":
            return self._child_expr(node, 0)
        if name == "D_OUT_BIND":
            return f"OUT {self._child_expr(node, 0)}"
        if name == "D_IN_OUT_BIND":
            return f"IN OUT {self._child_expr(node, 0)}"
        if name == "D_OR_ELS":
            return "OR"
        if name == "D_AND_TH":
            return "AND"
        if name == "D_OTHERS":
            return "OTHERS"
        if name == "D_IN_OP":
            return "IN"
        if name == "D_MEMBER":
            rhs = node.child(2)
            if rhs and rhs.name == "D_RANGE":
                return f"{self._child_expr(node, 0)} BETWEEN {self.expr(rhs).replace('..', ' AND ', 1)}"
            if rhs and rhs.name == "D_AGGREG":
                return f"{self._child_expr(node, 0)} IN ({self.expr(rhs)})"
            return f"{self._child_expr(node, 0)} IN {self.expr(rhs)}"
        if name == "D_F_CALL":
            callee_node = node.child(0)
            callee = self.expr(callee_node)
            args_node = node.child(1)
            args = args_node.list_nodes() if args_node else []
            upper = callee.upper()
            if callee_node and callee_node.name == "D_USED_O":
                if len(args) == 2 and upper in self._INFIX:
                    return f"{self.expr(args[0])} {callee} {self.expr(args[1])}"
                if len(args) == 1:
                    if upper.startswith("IS"):
                        return f"{self.expr(args[0])} {callee}"
                    return f"{callee} {self.expr(args[0])}"
                if not args:
                    return callee
            return callee + (
                f"({', '.join(self.expr(arg) for arg in args)})" if args else ""
            )
        if name == "Q_F_CALL":
            callee = self._child_expr(node, 0)
            argument = self._child_expr(node, 2) or "*"
            return f"{callee}({argument})"
        if name == "Q_ALIAS_":
            return f"{self._child_expr(node, 0)} {self._child_expr(node, 1)}"
        if name == "QI_CURSO":
            return node.lexeme() or ""
        if name == "Q_ORDER_":
            direction = {1: " ASC", 2: " DESC"}.get(node.attr(0), "")
            return self._child_expr(node, 1) + direction
        if name == "Q_SUBQUE":
            query = node.child(0)
            if not query:
                return self._unknown(node, "subquery")
            text = self._query(query)
            order = node.child(3)
            if order and order.list_values():
                text += f"\nORDER BY {self.expr(order)}"
            return f"({text})"
        if name in {"Q_SQL_ST", "Q_DSQL_ST"}:
            sequence = 1 if name == "Q_SQL_ST" else 0
            statement = node.child(sequence)
            if statement and statement.name == "Q_SELECT":
                return "(" + self._select(statement)[0].removesuffix(";") + ")"
            return self._unknown(node, "SQL expression")
        if name == "Q_CURSOR":
            params = node.child(0)
            if not params:
                return ""
            rendered = [self._parameter(param) for param in params.list_nodes()]
            return "(" + ", ".join(rendered) + ")" if rendered else ""
        if name == "D_FOR":
            return (
                f"FOR {self._child_expr(node, 0)} IN "
                f"{self._child_expr(node, 1)}"
            )
        if name == "D_WHILE":
            return f"WHILE {self._child_expr(node, 0)}"
        if name == "Q_CONNEC":
            return f"CONNECT BY {self._child_expr(node, 0)}"
        if name == "DS_USING_BIND":
            return self._list_expr(node)

        return self._unknown(node, "expression")

    def _parameter(self, node: DianaNode) -> str:
        modes = {
            "D_IN": "IN",
            "D_OUT": "OUT",
            "D_IN_OUT": "IN OUT",
        }
        mode = modes.get(node.name)
        if mode is None:
            return self._unknown(node, "parameter")
        result = (
            f"{self._child_expr(node, 0)} {mode} "
            f"{self._child_expr(node, 1)}"
        )
        default = node.child(2)
        pool_offset = node.attr(2)
        if (
            default
            and 0 < pool_offset < len(node.unit.parts[5])
            and node.unit.parts[5][pool_offset]
        ):
            result += f" DEFAULT {self.expr(default)}"
        return result

    def _signature(self, declaration: DianaNode, header: DianaNode) -> str:
        kind = "FUNCTION" if declaration.name == "DI_FUNCT" else "PROCEDURE"
        result = f"{kind} {declaration.lexeme() or ''}"
        params = header.child(0)
        if params:
            rendered = [self._parameter(param) for param in params.list_nodes()]
            if rendered:
                result += "(\n" + ",\n".join(
                    "  " + parameter for parameter in rendered
                ) + "\n)"
        if kind == "FUNCTION":
            result += f" RETURN {self._child_expr(header, 1)}"
        return result

    def declaration(self, node: DianaNode) -> list[str]:
        name = node.name
        if name in {"DS_DECL", "DS_ITEM"}:
            lines: list[str] = []
            for child in node.list_nodes():
                lines.extend(self.declaration(child))
            return lines
        if name == "D_S_DECL":
            declaration = node.child(0)
            header = node.child(1)
            if not declaration or not header:
                return [self._unknown(node, "subprogram declaration")]
            return [self._signature(declaration, header) + ";", ""]
        if name == "D_S_BODY":
            declaration = node.child(0)
            header = node.child(1)
            block = node.child(2)
            if not declaration or not header or not block:
                return [self._unknown(node, "subprogram body")]
            lines = [self._signature(declaration, header) + " IS"]
            lines.extend(self.block(block, package_level=False))
            lines.append("")
            return lines
        if name in {"D_VAR", "D_CONSTA"}:
            identifiers = self._child_expr(node, 0)
            constant = " CONSTANT" if name == "D_CONSTA" else ""
            text = f"{identifiers}{constant} {self._child_expr(node, 1)}"
            default = node.child(2)
            pool_offset = node.attr(2)
            if (
                default
                and 0 < pool_offset < len(node.unit.parts[5])
                and node.unit.parts[5][pool_offset]
            ):
                text += f" := {self.expr(default)}"
            return [text + ";"]
        if name == "D_EXCEPT":
            return [f"{self._child_expr(node, 0)} EXCEPTION;"]
        if name == "D_TYPE":
            identifier = self._child_expr(node, 0)
            definition = node.child(2)
            if definition and definition.name == "Q_CURSOR":
                value = "REF CURSOR"
            else:
                value = self.expr(definition)
            return [f"TYPE {identifier} IS {value};"]
        if name == "D_PRAGMA":
            params = self._child_expr(node, 1)
            suffix = f"({params})" if params else ""
            return [f"PRAGMA {self._child_expr(node, 0)}{suffix};"]
        if name == "Q_C_BODY":
            cursor_name = self._child_expr(node, 0)
            parameters = self._child_expr(node, 1)
            block = node.child(2)
            if not block or block.name != "D_BLOCK":
                return [self._unknown(node, "cursor declaration")]
            lines = [f"CURSOR {cursor_name}{parameters} IS"]
            lines.extend(self._statement_list(block.child(1)))
            return lines
        if name == "D_NULL_S":
            return ["NULL;"]
        return [self._unknown(node, "declaration")]

    def _statement_list(self, node: DianaNode | None) -> list[str]:
        if node is None:
            return []
        if node.name != "DS_STM":
            return self.statement(node)
        lines: list[str] = []
        for child in node.list_nodes():
            lines.extend(self.statement(child))
        return lines

    def _if(self, node: DianaNode) -> list[str]:
        lines: list[str] = []
        branches = node.list_nodes()
        for position, branch in enumerate(branches):
            if branch.name != "D_COND_C":
                lines.append(self._unknown(branch, "IF branch"))
                continue
            condition = branch.child(0)
            if condition:
                keyword = "IF" if position == 0 else "ELSIF"
                lines.append(f"{keyword} {self.expr(condition)} THEN")
            else:
                lines.append("ELSE")
            lines.extend(self._indent(self._statement_list(branch.child(1))))
        lines.append("END IF;")
        return lines

    def _loop(self, node: DianaNode) -> list[str]:
        iterator = node.child(0)
        if iterator:
            header = self.expr(iterator) + " LOOP"
        else:
            header = "LOOP"
        lines = [header]
        lines.extend(self._indent(self._statement_list(node.child(1))))
        lines.append("END LOOP;")
        return lines

    def _case(self, node: DianaNode) -> list[str]:
        selector = self._child_expr(node, 0)
        lines = ["CASE" + (f" {selector}" if selector else "")]
        alternatives = node.child(1)
        if not alternatives or alternatives.name != "DS_ALTER":
            return [self._unknown(node, "CASE")]
        for alternative in alternatives.list_nodes():
            if alternative.name != "D_ALTERN":
                lines.append(self._unknown(alternative, "CASE alternative"))
                continue
            choices = alternative.child(0)
            if choices:
                condition = ", ".join(
                    self.expr(choice) for choice in choices.list_nodes()
                )
                lines.append(f"WHEN {condition} THEN")
            else:
                lines.append("ELSE")
            lines.extend(self._indent(self._statement_list(alternative.child(1))))
        lines.append("END CASE;")
        return lines

    def _exception_handlers(self, node: DianaNode | None) -> list[str]:
        if node is None or node.name != "DS_ALTER" or not node.list_values():
            return []
        lines = ["EXCEPTION"]
        for alternative in node.list_nodes():
            if alternative.name != "D_ALTERN":
                lines.append(self._unknown(alternative, "exception handler"))
                continue
            choices_node = alternative.child(0)
            if choices_node:
                choices = " OR ".join(
                    self.expr(choice) for choice in choices_node.list_nodes()
                )
            else:
                choices = "OTHERS"
            lines.append(f"WHEN {choices} THEN")
            lines.extend(self._indent(self._statement_list(alternative.child(1))))
        return lines

    def _query(self, query: DianaNode, into: str = "") -> str:
        if query.name == "Q_BINARY":
            operators = {
                1: "UNION",
                2: "INTERSECT",
                3: "MINUS",
                4: "UNION ALL",
            }
            operator = operators.get(query.attr(1))
            left = query.child(0)
            right = query.child(2)
            if not operator or not left or not right:
                return self._unknown(query, "compound query")
            return f"{self._query(left, into)}\n{operator}\n{self._query(right)}"
        if query.name != "Q_EXP":
            return self._unknown(query, "query")
        projection_node = query.child(1)
        projection = self.expr(projection_node) if projection_node else "*"
        text = f"SELECT {projection}"
        if into:
            text += f"\nINTO {into}"
        table_expression = query.child(2)
        if table_expression:
            text += self._table_expression(table_expression)
        return text

    def _select(self, node: DianaNode) -> list[str]:
        query = node.child(0)
        if not query:
            return [self._unknown(node, "SELECT")]
        into = node.child(1)
        into_text = self.expr(into) if into and into.list_values() else ""
        text = self._query(query, into_text)
        order = node.child(2)
        if order and order.list_values():
            text += f"\nORDER BY {self.expr(order)}"
        return [text + ";"]

    def _table_expression(self, node: DianaNode) -> str:
        if node.name != "Q_TBL_EX":
            return "\n" + self._unknown(node, "table expression")
        text = f"\nFROM {self._child_expr(node, 0)}"
        where = node.child(1)
        if where:
            text += f"\nWHERE {self.expr(where)}"
        connect = node.child(2)
        if connect:
            text += f"\n{self.expr(connect)}"
        group = node.child(3)
        if group and group.list_values():
            text += f"\nGROUP BY {self.expr(group)}"
        having = node.child(4)
        if having:
            text += f"\nHAVING {self.expr(having)}"
        return text

    def statement(self, node: DianaNode) -> list[str]:
        name = node.name
        if name == "D_ASSIGN":
            return [self.expr(node) + ";"]
        if name == "D_P_CALL":
            callee = self._child_expr(node, 0)
            args_node = node.child(1)
            args = self.expr(args_node) if args_node and args_node.list_values() else ""
            return [callee + (f"({args})" if args else "") + ";"]
        if name == "D_RETURN":
            value = self._child_expr(node, 0)
            return ["RETURN" + (f" {value}" if value else "") + ";"]
        if name == "D_NULL_S":
            return ["NULL;"]
        if name == "D_IF":
            return self._if(node)
        if name == "D_CASE":
            return self._case(node)
        if name == "D_LOOP":
            return self._loop(node)
        if name == "D_EXIT":
            label = self._child_expr(node, 0)
            condition = self._child_expr(node, 1)
            text = "EXIT" + (f" {label}" if label else "")
            if condition:
                text += f" WHEN {condition}"
            return [text + ";"]
        if name == "D_RAISE":
            exception = self._child_expr(node, 0)
            return ["RAISE" + (f" {exception}" if exception else "") + ";"]
        if name == "D_PIPE":
            return [f"PIPE ROW({self._child_expr(node, 0)});"]
        if name == "Q_CLOSE_":
            return [f"CLOSE {self._child_expr(node, 0)};"]
        if name == "Q_OPEN_S":
            cursor = self._child_expr(node, 0)
            arguments = node.child(1)
            rendered = (
                self.expr(arguments)
                if arguments and arguments.list_values()
                else ""
            )
            return [f"OPEN {cursor}" + (f"({rendered})" if rendered else "") + ";"]
        if name == "Q_FETCH_":
            return [
                f"FETCH {self._child_expr(node, 0)} "
                f"INTO {self._child_expr(node, 1)};"
            ]
        if name == "Q_DOPEN_STM":
            text = (
                f"OPEN {self._child_expr(node, 0)} "
                f"FOR {self._child_expr(node, 1)}"
            )
            using = node.child(2)
            if using and using.list_values():
                text += f" USING {self.expr(using)}"
            return [text + ";"]
        if name == "Q_EXEC_IMMEDIATE":
            text = f"EXECUTE IMMEDIATE {self._child_expr(node, 0)}"
            into = node.child(1)
            if into:
                text += f" INTO {self.expr(into)}"
            using = node.child(2)
            if using and using.list_values():
                text += f" USING {self.expr(using)}"
            returning = node.child(3)
            if returning:
                text += f" RETURNING INTO {self.expr(returning)}"
            return [text + ";"]
        if name == "Q_SELECT":
            return self._select(node)
        if name in {"Q_SQL_ST", "Q_DSQL_ST"}:
            sequence = 1 if name == "Q_SQL_ST" else 0
            child = node.child(sequence)
            return self.statement(child) if child else []
        if name == "D_BLOCK":
            lines = ["DECLARE"]
            lines.extend(self._indent(self.block(node, package_level=False)))
            return lines
        if name in {"DS_ITEM", "DS_DECL"}:
            lines: list[str] = []
            for child in node.list_nodes():
                if child.name in {
                    "D_ASSIGN", "D_P_CALL", "D_RETURN", "D_NULL_S", "D_IF",
                    "D_LOOP", "D_CASE", "D_EXIT", "D_RAISE", "D_PIPE", "Q_CLOSE_", "Q_OPEN_S", "Q_FETCH_",
                    "Q_DOPEN_STM", "Q_EXEC_IMMEDIATE", "Q_SELECT", "Q_SQL_ST",
                    "Q_DSQL_ST", "D_BLOCK",
                }:
                    lines.extend(self.statement(child))
                else:
                    lines.extend(self.declaration(child))
            return lines
        return [self._unknown(node, "statement")]

    def block(self, node: DianaNode, *, package_level: bool) -> list[str]:
        if node.name != "D_BLOCK":
            return [self._unknown(node, "block")]
        declarations = node.child(0)
        statements = node.child(1)
        exceptions = node.child(2)
        lines: list[str] = []
        if declarations:
            for declaration in declarations.list_nodes():
                lines.extend(self.declaration(declaration))
        statement_lines = self._statement_list(statements)
        handler_lines = self._exception_handlers(exceptions)
        if package_level and not statement_lines and not handler_lines:
            return lines
        lines.append("BEGIN")
        lines.extend(self._indent(statement_lines or ["NULL;"]))
        lines.extend(handler_lines)
        lines.append("END;")
        return lines

    def render(self, *, rename: str | None = None) -> str:
        root = self.unit.root
        body = root.child(1)
        if body is None:
            raise UnwrapError("D_COMP_U has no A_UNIT_B")
        declaration = re.sub(
            r"\s+wrapped\s*$", "", self.unit.declaration, flags=re.IGNORECASE
        )
        if not re.match(r"^\s*CREATE\s+OR\s+REPLACE\b", declaration, re.IGNORECASE):
            declaration = "CREATE OR REPLACE " + declaration.lstrip()
        package_name_node = body.child(0)
        package_name = (
            package_name_node.lexeme() if package_name_node else "UNKNOWN_PACKAGE"
        )
        output_name = rename or package_name
        if rename:
            declaration = re.sub(
                rf'"?{re.escape(package_name)}"?\s*$',
                rename,
                declaration,
                flags=re.IGNORECASE,
            )
        lines = [declaration + " AS"]

        if body.name == "D_P_DECL":
            spec = body.child(1)
            if not spec or spec.name != "D_P_SPEC":
                raise UnwrapError("D_P_DECL has no D_P_SPEC")
            for sequence in (0, 1):
                declarations = spec.child(sequence)
                if declarations:
                    lines.extend(self._indent(self.declaration(declarations)))
        elif body.name == "D_P_BODY":
            block = body.child(1)
            if not block:
                raise UnwrapError("D_P_BODY has no block")
            lines.extend(self._indent(self.block(block, package_level=True)))
        else:
            raise UnwrapError(f"unsupported top-level unit {body.name}")

        lines.append(f"END {output_name};")
        lines.append("/")
        return "\n".join(lines).rstrip() + "\n"


def unwrap_unit(
    unit: WrappedUnit, *, strict: bool = True, rename: str | None = None
) -> str:
    return DianaRenderer(unit, strict=strict).render(rename=rename)


def unwrap(
    text: str, *, strict: bool = True, rename: str | None = None
) -> str:
    if re.search(r"(?m)^\s*a000000\s*$", text, re.IGNORECASE):
        return "\n".join(
            _render_base64_unit(unit, rename=rename).rstrip()
            for unit in parse_base64_wrapped(text)
        ) + "\n"
    return "\n".join(
        unwrap_unit(unit, strict=strict, rename=rename).rstrip()
        for unit in parse_wrapped(text)
    ) + "\n"


class _LineCursor:
    def __init__(self, lines: Sequence[str], position: int):
        self.lines = lines
        self.position = position

    def take(self, context: str) -> str:
        while self.position < len(self.lines):
            value = self.lines[self.position].strip()
            self.position += 1
            if value:
                return value
        raise ParseError(f"unexpected EOF while reading {context}")

    def take_raw(self, context: str) -> str:
        """Take a non-empty physical line without losing lexeme whitespace."""
        while self.position < len(self.lines):
            value = self.lines[self.position].rstrip("\r")
            self.position += 1
            if value:
                return value
        raise ParseError(f"unexpected EOF while reading {context}")


def _hex(value: str, context: str) -> int:
    try:
        return int(value, 16)
    except ValueError as exc:
        raise ParseError(f"invalid hexadecimal {context}: {value!r}") from exc


def _decode_lexeme(fragment: str) -> str:
    # Decode in one pass.  The order matters for bind names beginning with N:
    # "::nKod" is the escaped literal ":nKod", not a newline followed by "Kod".
    output: list[str] = []
    index = 0
    while index < len(fragment):
        if fragment.startswith("::", index):
            output.append(":")
            index += 2
        elif fragment.startswith(":n", index):
            output.append("\n")
            index += 2
        else:
            output.append(fragment[index])
            index += 1
    return "".join(output)


_HEX_TOKEN_RE = re.compile(r":?[0-9a-fA-F]+")


def _decode_numeric_tokens(tokens: Sequence[str]) -> list[int] | None:
    values: list[int] = []
    repeat = 1
    try:
        for token in tokens:
            if not _HEX_TOKEN_RE.fullmatch(token):
                return None
            if token.startswith(":"):
                repeat = int(token[1:], 16)
                if not 1 <= repeat <= 2_000_000:
                    return None
            else:
                if len(values) + repeat > 2_000_000:
                    return None
                values.extend([int(token, 16)] * repeat)
                repeat = 1
    except ValueError:
        return None
    return values if repeat == 1 else None


def _decode_numeric_rows(
    rows: Sequence[str],
    length: int,
    part_number: int,
    *,
    max_value: int | None = None,
) -> list[int] | None:
    """Decode a DIANA array, repairing physical newlines inside hex tokens."""
    physical = [row.rstrip("\r") for row in rows if row.strip()]
    separated = [token for row in physical for token in row.split()]
    values = _decode_numeric_tokens(separated)
    if (
        values is not None
        and len(values) == length
        and (max_value is None or all(value <= max_value for value in values))
    ):
        return values

    candidates: list[tuple[tuple[float, int, int], int, bool]] = []
    for index, (left, right) in enumerate(zip(physical, physical[1:])):
        left_tokens = left.split()
        right_tokens = right.split()
        if not left_tokens or not right_tokens or right[:1].isspace():
            continue
        left_token = left_tokens[-1]
        right_token = right_tokens[0]
        joined = left_token + right_token
        if not _HEX_TOKEN_RE.fullmatch(joined):
            continue
        joined_digits = joined.lstrip(":")
        if len(joined_digits) > 1 and joined_digits.startswith("0"):
            continue
        if (
            max_value is not None
            and not joined.startswith(":")
            and int(joined_digits, 16) > max_value
        ):
            continue
        left_valid = bool(_HEX_TOKEN_RE.fullmatch(left_token))
        right_valid = bool(_HEX_TOKEN_RE.fullmatch(right_token))
        mandatory = not left_valid or not right_valid
        if not mandatory and (
            left_token.startswith(":") or right_token.startswith(":")
        ):
            continue
        neighbors = [
            len(token.lstrip(":"))
            for token in (*left_tokens[-5:-1], *right_tokens[1:5])
            if _HEX_TOKEN_RE.fullmatch(token)
        ]
        joined_width = len(joined_digits)
        typical_width = statistics.median(neighbors) if neighbors else joined_width
        nearby_rows = [
            len(row)
            for row in (
                *physical[max(0, index - 3) : index],
                *physical[index + 2 : index + 5],
            )
            if len(row) > min(len(left), len(right))
        ]
        typical_row_length = (
            statistics.median(nearby_rows)
            if nearby_rows
            else len(left) + len(right)
        )
        score = (
            abs((len(left) + len(right)) - typical_row_length),
            abs(joined_width - typical_width),
            min(len(left), len(right)),
        )
        candidates.append((score, index, mandatory))

    mandatory_boundaries = {index for _, index, mandatory in candidates if mandatory}

    def rebuild(joined_boundaries: set[int]) -> list[int] | None:
        tokens: list[str] = []
        for index, row in enumerate(physical):
            row_tokens = row.split()
            if index - 1 in joined_boundaries:
                tokens[-1] += row_tokens[0]
                tokens.extend(row_tokens[1:])
            else:
                tokens.extend(row_tokens)
        return _decode_numeric_tokens(tokens)

    repaired = rebuild(mandatory_boundaries)
    if repaired is None:
        return None
    missing_joins = len(repaired) - length
    if missing_joins < 0:
        return None
    optional = sorted(
        (score, index)
        for score, index, mandatory in candidates
        if not mandatory and index not in mandatory_boundaries
    )
    if missing_joins > len(optional):
        return None
    selected = mandatory_boundaries | {
        index for _, index in optional[:missing_joins]
    }
    repaired = rebuild(selected)
    if (
        repaired is not None
        and len(repaired) == length
        and (max_value is None or all(value <= max_value for value in repaired))
    ):
        return repaired
    return None


def _parse_parts(cursor: _LineCursor, end_index: int) -> tuple[list[int], ...]:
    lines = cursor.lines
    parts: list[list[int]] = []
    node_length: int | None = None
    for part_number in range(1, 7):
        length = _hex(
            cursor.take(f"part {part_number} length"),
            f"part {part_number} length",
        )
        encoding = cursor.take(f"part {part_number} encoding")
        if length > 2_000_000:
            raise ParseError("DIANA part exceeds 2000000 values")
        expected_encoding = "2" if part_number <= 3 else "4"
        if encoding != expected_encoding:
            raise ParseError(
                f"part {part_number}: expected encoding {expected_encoding!r}, "
                f"got {encoding!r}"
            )
        if node_length is None:
            node_length = length
        elif part_number <= 4 and length != node_length:
            raise ParseError(
                f"part {part_number}: expected {node_length} values, got {length}"
            )

        data_start = cursor.position
        if part_number == 6:
            found_last: tuple[list[int], int] | None = None
            first_exact: tuple[list[int], int] | None = None
            fast_tokens: list[str] = []
            for data_end in range(data_start + 1, end_index + 1):
                fast_tokens.extend(lines[data_end - 1].split())
                fast_values = _decode_numeric_tokens(fast_tokens)
                if fast_values is not None and len(fast_values) < length:
                    continue
                values = _decode_numeric_rows(
                    lines[data_start:data_end],
                    length,
                    part_number,
                    max_value=node_length,
                )
                if values is not None:
                    if first_exact is None:
                        first_exact = values, data_end
                    trailer: list[str] = []
                    lookahead = data_end
                    while lookahead < end_index and len(trailer) < 3:
                        value = lines[lookahead].strip()
                        lookahead += 1
                        if value:
                            trailer.append(value)
                    if trailer == ["1", "4", "0"]:
                        found_last = values, data_end
                        break
            if found_last is None:
                found_last = first_exact
            if found_last is None:
                raise ParseError(
                    f"part {part_number}: cannot decode exactly {length} values"
                )
            values, cursor.position = found_last
            parts.append(values)
            continue

        next_encoding = "2" if part_number < 3 else "4"
        found: tuple[list[int], int] | None = None
        for data_end in range(data_start + 1, end_index - 1):
            next_length_text = lines[data_end].strip()
            if not re.fullmatch(r"[0-9a-fA-F]+", next_length_text):
                continue
            if lines[data_end + 1].strip() != next_encoding:
                continue
            if part_number < 4 and int(next_length_text, 16) != node_length:
                continue
            values = _decode_numeric_rows(
                lines[data_start:data_end],
                length,
                part_number,
                max_value=len(NODE_NAMES) if part_number == 1 else None,
            )
            if values is not None:
                found = values, data_end
                break
        if found is None:
            raise ParseError(
                f"part {part_number}: cannot decode exactly {length} values"
            )
        values, cursor.position = found
        parts.append(values)
    return tuple(parts)


def _parse_unit(
    lines: Sequence[str], declaration_index: int, end_index: int
) -> WrappedUnit:
    try:
        version_index = next(
            index
            for index in range(declaration_index + 1, end_index)
            if lines[index].strip() == "9200000"
        )
    except StopIteration as exc:
        raise ParseError(
            f"no 9200000 marker after line {declaration_index + 1}"
        ) from exc

    cursor = _LineCursor(lines, version_index + 1)
    for expected in ("1", "4", "0"):
        actual = cursor.take("9i preamble")
        if actual != expected:
            raise ParseError(
                f"line {cursor.position}: expected {expected!r}, got {actual!r}"
            )

    lexicon_length = _hex(cursor.take("lexicon length"), "lexicon length")
    lexicon_encoding = cursor.take("lexicon encoding")
    if not re.fullmatch(r"[0-9a-fA-F]+\s+:[0-9a-fA-F]+:", lexicon_encoding):
        raise ParseError(
            f"line {cursor.position}: malformed lexicon encoding "
            f"{lexicon_encoding!r}"
        )
    lexicon: list[str] = []
    buffer = ""
    while len(lexicon) < lexicon_length:
        line = cursor.take_raw("lexicon")
        if not line or line[0] not in "0123456789abcdefABCDEF":
            raise ParseError(f"line {cursor.position}: malformed lexicon line {line!r}")
        while line[-1] not in ":+":
            # USER_SOURCE/CLOB exports can split a wrapper line at an arbitrary
            # byte, including inside an identifier or immediately before ':';
            # such physical breaks carry no continuation marker.
            line += cursor.take_raw("continued lexicon line")
        if len(line) < 2:
            raise ParseError(f"line {cursor.position}: malformed lexicon line {line!r}")
        terminator = line[-1]
        buffer += _decode_lexeme(line[1:-1])
        if terminator == ":":
            lexicon.append(buffer)
            buffer = ""

    for _ in range(3):
        if cursor.take("lexicon trailer") != "0":
            raise ParseError(f"line {cursor.position}: expected lexicon trailer 0")

    parts = _parse_parts(cursor, end_index)

    return WrappedUnit(
        declaration=lines[declaration_index].strip(),
        version=lines[version_index].strip(),
        lexicon=lexicon,
        parts=parts,
        start_line=declaration_index + 1,
        end_line=cursor.position,
    )


_DECLARATION_RE = re.compile(
    r"^\s*(?:CREATE\s+OR\s+REPLACE\s+)?"
    r"(?:(?:NON)?EDITIONABLE\s+)?"
    r"(?:PACKAGE(?:\s+BODY)?|TYPE(?:\s+BODY)?|FUNCTION|PROCEDURE)\b"
    r".*\bwrapped\s*$",
    re.IGNORECASE,
)


def _decode_source_bytes(data: bytes, context: str) -> str:
    """Decode source exported in UTF-8 or a common Polish Oracle code page."""
    for encoding in ("utf-8-sig", "cp1250", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            pass
    raise ParseError(f"cannot decode {context}")  # pragma: no cover


def _read_source(path: pathlib.Path) -> str:
    data = path.read_bytes()
    return _decode_source_bytes(_repair_chunked_export_bytes(data), str(path))


def _repair_chunked_export_bytes(data: bytes, chunk_size: int = 4000) -> bytes:
    """Remove line separators printed between fixed-size byte chunks."""
    if len(data) <= chunk_size:
        return data
    pieces: list[bytes] = []
    position = 0
    separators = 0
    while len(data) - position > chunk_size:
        pieces.append(data[position : position + chunk_size])
        position += chunk_size
        if data.startswith(b"\r\n", position):
            position += 2
        elif data.startswith(b"\n", position):
            position += 1
        else:
            return data
        separators += 1
    pieces.append(data[position:])
    return b"".join(pieces) if separators else data


def _repair_chunked_export(text: str) -> str:
    """Remove newlines injected between fixed-size source export chunks.

    Several real-world corpus files were assembled by printing consecutive
    4000-byte CLOB chunks with a line-oriented client.  Its separator is
    not part of the wrapped source and can therefore split a lexeme or a
    hexadecimal DIANA token.  The signature is deterministic: after every
    4000 source bytes there is one extra LF (or CRLF).  Only apply the
    repair when that signature holds through the complete input.
    """
    for encoding in ("utf-8", "cp1250", "latin-1"):
        try:
            data = text.encode(encoding)
        except UnicodeEncodeError:
            continue
        repaired = _repair_chunked_export_bytes(data)
        if repaired != data:
            return repaired.decode(encoding)
    return text


def _parse_base64_unit(
    lines: Sequence[str], declaration_index: int, end_index: int
) -> Base64WrappedUnit:
    cursor = _LineCursor(lines, declaration_index + 1)
    marker = cursor.take("10g marker")
    if marker.lower() != "a000000":
        raise ParseError(
            f"line {cursor.position}: expected 'a000000', got {marker!r}"
        )
    db_version = cursor.take("10g database version")
    if not re.fullmatch(r"[0-9a-fA-F]+", db_version):
        raise ParseError(
            f"line {cursor.position}: invalid database version {db_version!r}"
        )
    for _ in range(15):
        if cursor.take("10g header") != "abcd":
            raise ParseError(f"line {cursor.position}: expected 10g header 'abcd'")
    object_type = _hex(cursor.take("10g object type"), "10g object type")
    lengths = cursor.take("10g lengths").split()
    if len(lengths) != 2:
        raise ParseError(
            f"line {cursor.position}: expected unwrapped and wrapped lengths"
        )
    unwrapped_length = _hex(lengths[0], "10g unwrapped length")
    wrapped_length = _hex(lengths[1], "10g wrapped length")

    payload_lines = [line.strip() for line in lines[cursor.position:end_index] if line.strip()]
    if not payload_lines:
        raise ParseError("10g wrapper has no Base64 payload")
    if any(not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", line) for line in payload_lines):
        raise ParseError("10g wrapper contains a malformed Base64 line")
    encoded = "".join(payload_lines)
    encoded_with_breaks_length = len(encoded) + len(payload_lines) - 1
    if encoded_with_breaks_length != wrapped_length:
        raise ParseError(
            "10g wrapped length mismatch: "
            f"declared {wrapped_length}, decoded header contains "
            f"{encoded_with_breaks_length} characters"
        )
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ParseError(f"invalid 10g Base64 payload: {exc}") from exc
    if len(blob) <= 20:
        raise ParseError("10g Base64 payload is shorter than its 20-byte digest")
    compressed = bytes(ORACLE_10G_CHARMAP[value] for value in blob[20:])
    try:
        unwrapped = zlib.decompress(compressed)
    except zlib.error as exc:
        raise ParseError(f"cannot decompress 10g payload: {exc}") from exc
    if len(unwrapped) != unwrapped_length:
        raise ParseError(
            "10g unwrapped length mismatch: "
            f"declared {unwrapped_length}, decoded {len(unwrapped)}"
        )
    if not unwrapped.endswith(b"\x00"):
        raise ParseError("10g unwrapped source has no trailing NUL")
    source = _decode_source_bytes(unwrapped[:-1], "10g unwrapped source")
    return Base64WrappedUnit(
        declaration=lines[declaration_index].strip(),
        db_version=db_version,
        object_type=object_type,
        unwrapped_length=unwrapped_length,
        wrapped_length=wrapped_length,
        source=source,
        start_line=declaration_index + 1,
        end_line=end_index,
    )


def parse_base64_wrapped(text: str) -> list[Base64WrappedUnit]:
    """Parse and decode all Oracle 10g+ Base64 wrapped units from *text*."""
    lines = _repair_chunked_export(text).splitlines()
    starts = [
        index for index, line in enumerate(lines) if _DECLARATION_RE.match(line)
    ]
    if not starts:
        raise ParseError("no wrapped PL/SQL declaration found")
    units: list[Base64WrappedUnit] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        units.append(_parse_base64_unit(lines, start, end))
    return units


_TOP_LEVEL_NAME_RE = re.compile(
    r"^(?P<prefix>\s*(?:CREATE\s+OR\s+REPLACE\s+)?"
    r"(?:(?:NON)?EDITIONABLE\s+)?"
    r"(?:PACKAGE(?:\s+BODY)?|TYPE(?:\s+BODY)?|FUNCTION|PROCEDURE)\s+)"
    r"(?P<name>(?:\"[^\"]+\"|[A-Za-z][\w$#]*)(?:\s*\.\s*"
    r"(?:\"[^\"]+\"|[A-Za-z][\w$#]*))?)",
    re.IGNORECASE,
)


def _render_base64_unit(unit: Base64WrappedUnit, rename: str | None = None) -> str:
    source = unit.source.lstrip()
    match = _TOP_LEVEL_NAME_RE.match(source)
    if not match:
        raise UnwrapError("cannot identify top-level name in 10g unwrapped source")
    old_name = re.split(r"\s*\.\s*", match.group("name"))[-1].strip('"')
    if rename:
        source = source[: match.start("name")] + rename + source[match.end("name") :]
        source = re.sub(
            rf"(?im)^(\s*END\s+)(?:\"{re.escape(old_name)}\"|{re.escape(old_name)})(\s*;\s*)$",
            rf"\g<1>{rename}\g<2>",
            source,
            count=1,
        )
    if not re.match(r"^\s*CREATE\s+OR\s+REPLACE\b", source, re.IGNORECASE):
        source = "CREATE OR REPLACE " + source
    source = source.rstrip()
    if not source.endswith("/"):
        source += "\n/"
    return source + "\n"


def parse_wrapped(text: str) -> list[WrappedUnit]:
    """Parse all 9i wrapped units from *text*."""
    lines = _repair_chunked_export(text).splitlines()
    starts = [
        index for index, line in enumerate(lines) if _DECLARATION_RE.match(line)
    ]
    if not starts:
        raise ParseError("no CREATE OR REPLACE ... wrapped declaration found")
    units = [
        _parse_unit(
            lines,
            start,
            starts[position + 1] if position + 1 < len(starts) else len(lines),
        )
        for position, start in enumerate(starts)
    ]
    for unit in units:
        if unit.version != "9200000":
            raise ParseError(f"unsupported wrap version {unit.version!r}")
        if len({len(part) for part in unit.parts[:4]}) != 1:
            raise ParseError("DIANA parts 1-4 have inconsistent lengths")
    return units


def _inspect(unit: WrappedUnit) -> str:
    lines = [
        f"{unit.declaration}",
        f"  input lines: {unit.start_line}-{unit.end_line}",
        f"  lexicon entries: {len(unit.lexicon)}",
        "  part lengths: " + ", ".join(str(len(part)) for part in unit.parts),
        f"  root: {unit.root.name}@{unit.root.index}",
        "  node kinds:",
    ]
    histogram = unit.node_histogram()
    for name, count in sorted(histogram.items(), key=lambda item: (-item[1], item[0])):
        lines.append(f"    {name:20} {count}")
    return "\n".join(lines)


def _inspect_base64(unit: Base64WrappedUnit) -> str:
    return "\n".join(
        (
            unit.declaration,
            f"  input lines: {unit.start_line}-{unit.end_line}",
            "  format: Oracle 10g+ Base64/substitution/zlib",
            f"  database version tag: {unit.db_version}",
            f"  object type: {unit.object_type:x}",
            f"  wrapped length: {unit.wrapped_length}",
            f"  unwrapped length: {unit.unwrapped_length}",
        )
    )


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pun",
        description=(
            "PUN — PL/SQL Universal Unwrapper for Oracle 7/8/9i DIANA/IDL "
            "and 10g+ wrap formats."
        ),
        epilog=(
            "PUN works entirely offline. Use it only with PL/SQL that you own "
            "or are authorized to inspect."
        ),
    )
    parser.add_argument("input", type=pathlib.Path, help="wrapped SQL or PLB file")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        help="write reconstructed PL/SQL to this file (default: stdout)",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="show wrapper metadata and DIANA node statistics",
    )
    parser.add_argument(
        "--best-effort",
        action="store_true",
        help="emit diagnostics for unsupported DIANA nodes instead of failing",
    )
    parser.add_argument(
        "--rename",
        metavar="NAME",
        help="replace the top-level unit name for safe compilation checks",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli().parse_args(argv)
    try:
        source = _read_source(args.input)
        is_base64 = bool(
            re.search(r"(?m)^\s*a000000\s*$", source, re.IGNORECASE)
        )
        if args.inspect:
            if is_base64:
                print(
                    "\n\n".join(
                        _inspect_base64(unit)
                        for unit in parse_base64_wrapped(source)
                    )
                )
            else:
                print("\n\n".join(_inspect(unit) for unit in parse_wrapped(source)))
            return 0
        output = unwrap(
            source,
            strict=not args.best_effort,
            rename=args.rename,
        )
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0
    except (OSError, ParseError, UnwrapError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
