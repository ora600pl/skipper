import os
import struct
import tempfile
import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.rico2 import execute


class Rico2ToolTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.block_size = 8192
        self.datafiles = {}
        for file_id in (1, 2):
            path = os.path.join(self.tempdir.name, "file{0}.dbf".format(file_id))
            block = bytearray(self.block_size)
            block[4:8] = struct.pack("I", file_id * 4194304 + 1)
            block[32:48] = b"RICO2-MCP-BLOCK!"
            with open(path, "wb") as output:
                output.write(bytes(self.block_size))
                output.write(block)
            self.datafiles[file_id] = path
        self.listfile = os.path.join(self.tempdir.name, "listfile.txt")
        with open(self.listfile, "w") as output:
            for file_id, path in self.datafiles.items():
                output.write("{0} {1}\n".format(file_id, path))

    def call(self, commands, **options):
        arguments = {"listfile": self.listfile, "commands": commands}
        arguments.update(options)
        return execute(arguments)

    def test_runs_read_only_command_families_in_one_session(self):
        result = self.call([
            "info",
            "set dba 1,1",
            "show dba",
            "dump offset 32 count 16",
            "examine /c offset 32 count 16",
            "print kcbh",
            "map",
            "find /c RICO2",
            "checksum",
            "verify",
            "help",
            "quit",
            "show",
        ])
        self.assertIn("Size(blks)", result)
        self.assertIn("0x400001", result)
        self.assertIn("RICO2-MCP-BLOCK!", result)
        self.assertIn("Found at offset: 32", result)
        self.assertIn("BBED-compatible commands", result)
        self.assertIn("session ended by QUIT", result)
        self.assertNotIn("rico2[13]", result)

    def test_modify_requires_explicit_confirmation_and_can_be_undone(self):
        commands = ["set dba 1,1", "set offset 32", "modify -h deadbeef", "undo", "show dirty"]
        with self.assertRaisesRegex(ToolError, "confirm_modifications=true"):
            self.call(commands)
        result = self.call(commands, confirm_modifications=True)
        self.assertIn("New value: deadbeef", result)
        self.assertIn("In-memory changes discarded", result)
        self.assertIn("No", result)
        with open(self.datafiles[1], "rb") as source:
            source.seek(self.block_size + 32)
            self.assertEqual(b"RICO", source.read(4))

    def test_disk_commands_require_opt_in_and_save_persists_batch_changes(self):
        commands = [
            "set dba 1,1",
            "set offset 32",
            "assign /x deadbeef",
            "set mode edit",
            "sum apply",
            "save",
        ]
        with self.assertRaisesRegex(ToolError, "allow_disk_writes=true"):
            self.call(commands, confirm_modifications=True)
        result = self.call(
            commands, confirm_modifications=True, allow_disk_writes=True
        )
        self.assertIn("successfully saved to disk", result)
        with open(self.datafiles[1], "rb") as source:
            source.seek(self.block_size + 32)
            self.assertEqual(bytes.fromhex("deadbeef"), source.read(4))

    def test_copy_is_available_with_disk_write_opt_in(self):
        result = self.call(
            ["set dba 1,1", "set mode edit", "copy to dba 2,1"],
            allow_disk_writes=True,
        )
        self.assertIn("Copied File 1, Block 1 to File 2, Block 1", result)
        with open(self.datafiles[2], "rb") as target:
            target.seek(self.block_size + 32)
            self.assertEqual(b"RICO2-MCP-BLOCK!", target.read(16))

    def test_batch_consent_is_checked_before_an_earlier_disk_write(self):
        with open(self.datafiles[2], "r+b") as target:
            target.seek(self.block_size + 32)
            target.write(b"KEEP")
        with self.assertRaisesRegex(ToolError, "confirm_modifications"):
            self.call(["set dba 1,1", "set mode edit", "copy to dba 2,1",
                       "assign /x deadbeef"], allow_disk_writes=True)
        with open(self.datafiles[2], "rb") as target:
            target.seek(self.block_size + 32)
            self.assertEqual(b"KEEP", target.read(4))

    def test_validation_and_command_errors_become_tool_errors(self):
        with self.assertRaisesRegex(ToolError, "listfile"):
            execute({"commands": "help"})
        with self.assertRaisesRegex(ToolError, "command 2 failed"):
            self.call(["set dba 1,1", "frobnicate"])


if __name__ == "__main__":
    unittest.main()
