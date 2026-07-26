import json
import os
import struct
import tempfile
import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_redo import (
    Change,
    RBA,
    _decode_number,
    _parse_quick_multi_insert,
    analyze,
)


def align4(value):
    return (value + 3) & ~3


def change_vector(major, minor, object_id, elements, class_number=1,
                  container=6, dba=0x01009634):
    header = bytearray(32)
    header[0] = major
    header[1] = minor
    struct.pack_into("<H", header, 2, class_number)
    struct.pack_into("<H", header, 4, 22)
    struct.pack_into("<H", header, 6, object_id >> 16)
    struct.pack_into("<I", header, 8, dba)
    struct.pack_into("<Q", header, 12, 100)
    header[20] = 1
    struct.pack_into("<H", header, 22, object_id & 0xFFFF)
    struct.pack_into("<I", header, 24, container)

    directory_size = 2 + len(elements) * 2
    directory = bytearray(directory_size)
    struct.pack_into("<H", directory, 0, directory_size)
    for index, element in enumerate(elements):
        struct.pack_into("<H", directory, 2 + index * 2, len(element))
    output = bytes(header) + bytes(directory)
    output += b"\x00" * (align4(len(output)) - len(output))
    for element in elements:
        output += element
        output += b"\x00" * (align4(len(output)) - len(output))
    return output


def redo_record(changes, scn, sub_scn=1, container=6):
    output = bytearray(24)
    output[4] = 1
    struct.pack_into("<I", output, 8, scn)
    struct.pack_into("<H", output, 12, sub_scn)
    struct.pack_into("<I", output, 16, container)
    output.extend(b"".join(changes))
    struct.pack_into("<I", output, 0, len(output))
    return bytes(output)


def synthetic_archive(records, sequence=456):
    block_size = 512
    data = bytearray(block_size * 6)
    for block in range(1, 6):
        base = block * block_size
        data[base] = 1
        data[base + 1] = 0x22
        struct.pack_into("<I", data, base + 8, sequence)
        struct.pack_into("<H", data, base + 12, 16)

    block = 2
    offset = 16
    for record in records:
        start_block = block
        start_offset = offset
        remaining = memoryview(record)
        while remaining:
            available = block_size - offset
            count = min(available, len(remaining))
            base = block * block_size + offset
            data[base:base + count] = remaining[:count]
            remaining = remaining[count:]
            offset += count
            if remaining:
                block += 1
                offset = 16
        if start_block != block:
            struct.pack_into("<H", data, start_block * block_size + 12, start_offset)
        if offset == block_size:
            block += 1
            offset = 16
    return bytes(data)


def update_archive(object_id=74536):
    xid = struct.pack("<HHI", 1, 2, 3)

    transaction = bytearray(16)
    transaction[8:16] = xid
    object_pair = struct.pack("<II", object_id, object_id)
    undo_kdo = bytearray(24)
    undo_kdo[10] = 5
    old_columns = struct.pack("<H", 1)
    old_value = b"\xc1\x0b"  # NUMBER 10
    supplemental_header = bytes(20)
    supplemental_columns = struct.pack("<H", 1)
    supplemental_lengths = struct.pack("<H", 3)
    row_id = b"\xc2\x0a\x64"  # NUMBER 999
    undo = change_vector(
        5,
        1,
        object_id,
        [
            bytes(transaction),
            object_pair,
            bytes(undo_kdo),
            old_columns,
            old_value,
            supplemental_header,
            supplemental_columns,
            supplemental_lengths,
            row_id,
        ],
    )

    redo_kdo = bytes(24)
    update = change_vector(
        11,
        5,
        object_id,
        [bytes(24), redo_kdo, struct.pack("<H", 1), b"\xc1\x15"],
    )
    dml_record = redo_record([undo, update], 100)

    boundary_element = bytearray(20)
    struct.pack_into("<I", boundary_element, 0, 2)
    struct.pack_into("<I", boundary_element, 4, 3)
    struct.pack_into("<I", boundary_element, 16, 2)
    boundary = change_vector(
        5, 4, 0, [bytes(boundary_element)], class_number=17
    )
    commit_record = redo_record([boundary], 101)
    return synthetic_archive([dml_record, commit_record])


class OracleRedoTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.archive = os.path.join(self.tempdir.name, "redo.arc")
        with open(self.archive, "wb") as output:
            output.write(update_archive())
        self.dictionary = os.path.join(self.tempdir.name, "dictionary.json")
        with open(self.dictionary, "w", encoding="utf-8") as output:
            json.dump({
                "objects": [{
                    "owner": "HR",
                    "name": "T",
                    "object_id": 74536,
                    "data_object_id": 74536,
                    "columns": [
                        {"id": 1, "name": "ID", "data_type": "NUMBER"},
                        {"id": 2, "name": "VALUE", "data_type": "NUMBER"},
                    ],
                }],
            }, output)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_analyzer_reports_column_before_after_and_row_locator(self):
        result = json.loads(analyze({
            "files": self.archive,
            "object": "74536:74536",
            "dictionary_path": self.dictionary,
        }))
        self.assertEqual(result["summary"]["events_found"], 1)
        event = result["events"][0]
        self.assertEqual(event["operation"], "UPDATE")
        self.assertEqual(event["transaction"]["status"], "COMMITTED")
        self.assertEqual(event["transaction"]["commit_scn"], 101)
        self.assertEqual(event["column_changes"], [{
            "column_id": 2,
            "column_name": "VALUE",
            "before": {"known": True, "type": "NUMBER", "value": "10"},
            "after": {"known": True, "type": "NUMBER", "value": "20"},
        }])
        self.assertEqual(
            event["row_locator"][0]["value"]["value"],
            "999",
        )
        self.assertEqual(result["change_vectors"][0]["opcode"], "OP:11.5")

    def test_analyzer_works_without_dictionary(self):
        result = json.loads(analyze({
            "files": [self.archive],
            "object": "74536:74536",
            "include_change_vectors": False,
        }))
        change = result["events"][0]["column_changes"][0]
        self.assertEqual(change["column_id"], 2)
        self.assertEqual(change["before"]["value"], "10")
        self.assertNotIn("column_name", change)
        self.assertNotIn("change_vectors", result)

    def test_analyzer_accepts_inline_column_metadata(self):
        result = json.loads(analyze({
            "files": self.archive,
            "object": "74536:74536",
            "owner": "HR",
            "object_name": "T",
            "columns": [
                {"id": 1, "name": "ID", "data_type": "NUMBER"},
                {"id": 2, "name": "VALUE", "data_type": "NUMBER"},
            ],
        }))
        self.assertEqual(result["object"]["metadata_source"], "inline_columns")
        self.assertEqual(
            result["events"][0]["column_changes"][0]["column_name"],
            "VALUE",
        )

    def test_qmi_decodes_multiple_heap_rows(self):
        row1 = b"\x2c\x00\x02\x02\xc2\x02\x01A"
        row2 = b"\x2c\x00\x02\x02\xc2\x03\x01B"
        header = bytearray(20)
        struct.pack_into("<H", header, 18, 2)
        change = Change(
            major=11,
            minor=11,
            class_number=1,
            afn=1,
            object_id=1,
            dba=1,
            scn=1,
            sequence=1,
            change_type=0,
            container=1,
            flags=0,
            elements=[
                bytes(24),
                bytes(header),
                struct.pack("<HH", len(row1), len(row2)),
                row1 + row2,
            ],
            record_rba=RBA(1, 2, 16),
        )
        rows = _parse_quick_multi_insert(change, 2)
        self.assertEqual(_decode_number(rows[0][0].raw), "100")
        self.assertEqual(rows[0][1].raw, b"A")
        self.assertEqual(_decode_number(rows[1][0].raw), "200")

    def test_rejects_bad_target_and_dictionary_mismatch(self):
        with self.assertRaises(ToolError):
            analyze({"files": self.archive, "object": "74536"})
        with self.assertRaises(ToolError):
            analyze({
                "files": self.archive,
                "object": "1:1",
                "dictionary_path": self.dictionary,
            })
        with self.assertRaises(ToolError):
            analyze({
                "files": self.archive,
                "object": "74536:74536",
                "dictionary_path": self.dictionary,
                "columns": [{"id": 1, "name": "ID", "data_type": "NUMBER"}],
            })
        short_file = os.path.join(self.tempdir.name, "short.redo")
        with open(short_file, "wb") as output:
            output.write(b"not redo")
        with self.assertRaises(ToolError):
            analyze({"files": short_file, "object": "74536:74536"})


if __name__ == "__main__":
    unittest.main()
