#!/usr/bin/env python3
"""Offline parser and unwrapper for Oracle's pre-10g PL/SQL wrap format.

The 9i format is a textual serialization of Oracle's DIANA/IDL tree.  It is
not the Base64/substitution format used by Oracle 10g and newer.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import pathlib
import re
import sys
from typing import Sequence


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
        if name in {"DS_APPLY", "DS_EXP", "DS_ID", "DS_NAME", "DS_PARAM"}:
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
        if name == "D_FOR":
            return (
                f"FOR {self._child_expr(node, 0)} IN "
                f"{self._child_expr(node, 1)}"
            )
        if name == "D_WHILE":
            return f"WHILE {self._child_expr(node, 0)}"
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
        if default:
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
            if default:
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

    def _select(self, node: DianaNode) -> list[str]:
        query = node.child(0)
        if not query or query.name != "Q_EXP":
            return [self._unknown(node, "SELECT")]
        projection_node = query.child(1)
        projection = self.expr(projection_node) if projection_node else "*"
        text = f"SELECT {projection}"
        into = node.child(1)
        if into and into.list_values():
            text += f"\nINTO {self.expr(into)}"
        table_expression = query.child(2)
        if table_expression:
            text += self._table_expression(table_expression)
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
        if name == "Q_CLOSE_":
            return [f"CLOSE {self._child_expr(node, 0)};"]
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


def unwrap(text: str, *, strict: bool = True) -> str:
    return "\n".join(unwrap_unit(unit, strict=strict).rstrip() for unit in parse_wrapped(text)) + "\n"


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


def _parse_unit(lines: Sequence[str], declaration_index: int) -> WrappedUnit:
    try:
        version_index = next(
            index
            for index in range(declaration_index + 1, len(lines))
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
        line = cursor.take("lexicon")
        if len(line) < 2 or line[0] not in "0123456789abcdefABCDEF":
            raise ParseError(f"line {cursor.position}: malformed lexicon line {line!r}")
        terminator = line[-1]
        if terminator not in ":+":
            raise ParseError(
                f"line {cursor.position}: bad lexicon terminator in {line!r}"
            )
        buffer += _decode_lexeme(line[1:-1])
        if terminator == ":":
            lexicon.append(buffer)
            buffer = ""

    for _ in range(3):
        if cursor.take("lexicon trailer") != "0":
            raise ParseError(f"line {cursor.position}: expected lexicon trailer 0")

    parts: list[list[int]] = []
    for part_number in range(1, 7):
        length = _hex(
            cursor.take(f"part {part_number} length"),
            f"part {part_number} length",
        )
        cursor.take(f"part {part_number} encoding")
        values: list[int] = []
        repeat = 1
        while len(values) < length:
            line = cursor.take(f"part {part_number}")
            for token in line.split():
                if token.startswith(":"):
                    repeat = _hex(token[1:], f"part {part_number} repeat")
                    if repeat < 1:
                        raise ParseError(
                            f"part {part_number}: repeat must be positive"
                        )
                    continue
                number = _hex(token, f"part {part_number} value")
                values.extend([number] * repeat)
                repeat = 1
                if len(values) > length:
                    raise ParseError(
                        f"part {part_number}: decoded more than {length} values"
                    )
        if repeat != 1:
            raise ParseError(f"part {part_number}: dangling repeat marker")
        parts.append(values)

    return WrappedUnit(
        declaration=lines[declaration_index].strip(),
        version=lines[version_index].strip(),
        lexicon=lexicon,
        parts=tuple(parts),
        start_line=declaration_index + 1,
        end_line=cursor.position,
    )


_DECLARATION_RE = re.compile(
    r"^\s*CREATE\s+OR\s+REPLACE\b.*\bwrapped\s*$", re.IGNORECASE
)


def parse_wrapped(text: str) -> list[WrappedUnit]:
    """Parse all 9i wrapped units from *text*."""
    lines = text.splitlines()
    starts = [
        index for index, line in enumerate(lines) if _DECLARATION_RE.match(line)
    ]
    if not starts:
        raise ParseError("no CREATE OR REPLACE ... wrapped declaration found")
    units = [_parse_unit(lines, index) for index in starts]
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


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse and unwrap Oracle 7/8/9i wrapped PL/SQL (9200000 format)."
    )
    parser.add_argument("input", type=pathlib.Path, help="wrapped SQL/PLB file")
    parser.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        help="write reconstructed PL/SQL to this file (default: stdout)",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="show parsed DIANA section and node statistics",
    )
    parser.add_argument(
        "--best-effort",
        action="store_true",
        help="emit comments for unsupported nodes instead of failing",
    )
    parser.add_argument(
        "--rename",
        metavar="NAME",
        help="replace the top-level unit name (useful for safe compile checks)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli().parse_args(argv)
    try:
        units = parse_wrapped(args.input.read_text(encoding="utf-8"))
        if args.inspect:
            print("\n\n".join(_inspect(unit) for unit in units))
            return 0
        output = "\n".join(
            unwrap_unit(
                unit,
                strict=not args.best_effort,
                rename=args.rename,
            ).rstrip()
            for unit in units
        ) + "\n"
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
