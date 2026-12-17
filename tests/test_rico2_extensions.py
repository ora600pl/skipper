import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.server import McpServer
from skipper_mcp.tools.rico2 import execute, _load_engine
from skipper_mcp.tools.rico2_named import inspect_block, read_row, select_rows, set_column


VENDOR = Path(__file__).resolve().parents[1] / 'tools' / 'rico2'
spec = importlib.util.spec_from_file_location('skipper_resize_fixtures', VENDOR / 'test_heap_resize.py')
fixtures = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {'rico2': _load_engine()}):
    spec.loader.exec_module(fixtures)


class Rico2ExtensionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name) / 'copy.dbf'
        self.listfile = Path(self.temp.name) / 'files.txt'
        self.listfile.write_text('1 {0}\n'.format(self.data))
        self.install(fixtures.make_heap([[b'Alice', b'old'], [b'Bob', b'keep']]))

    def install(self, image):
        self.block_id = struct.unpack_from('<I', image, 4)[0] & ((1 << 22) - 1)
        with self.data.open('wb') as stream:
            stream.seek(self.block_id * 8192)
            stream.write(image)
        self.original = bytes(image)
        self.args = {'listfile': str(self.listfile), 'file_id': 1, 'block_id': self.block_id}

    def disk_block(self):
        with self.data.open('rb') as stream:
            stream.seek(self.block_id * 8192)
            return stream.read(8192)

    def test_read_tools_and_registry(self):
        self.assertIn('kdbh', inspect_block(dict(self.args, structures=['kdbh'])))
        self.assertIn('sb2 kdbr[0]', inspect_block(dict(self.args, structures=['kdbr[0]'])))
        self.assertIn('Alice', read_row(dict(self.args, row_slot=0, column_types='cc')))
        self.assertIn('Found at *kdbr[0]', select_rows(dict(self.args, column=0, value='Alice')))
        registry = McpServer(None).registry
        self.assertIn('Alice', registry.call('rico2_read_row', dict(self.args, row_slot=0)))
        descriptions = {tool['name']: tool for tool in registry.descriptions()}
        props = descriptions['rico2_set_column']['inputSchema']['properties']
        self.assertTrue(props['dry_run']['default'])
        self.assertFalse(props['force']['default'])
        self.assertEqual(self.original, self.disk_block())

    def test_preview_and_save_preserve_neighbours(self):
        value = 'Zażółć "x"\nSAVE\n' + 'x' * 251
        args = dict(self.args, row_slot=0, column=1, string_value=value)
        self.assertIn('Preview only', set_column(args))
        self.assertEqual(self.original, self.disk_block())
        self.assertIn('Saved and reloaded', set_column(dict(args, dry_run=False)))
        values = fixtures.column_values(fixtures.load_image(self.disk_block()))
        self.assertEqual([['416c696365', value.encode().hex()], ['426f62', '6b656570']], values)

    def test_raw_column_set_requires_confirmation_for_all_forms(self):
        for command in ('set *kdbr[0].col1="X"', ' SET *KDBR[0].COL[1] = NULL',
                        'set *kdbr[0] = "X"', "set *kdbr[0].col1 = X'4142'"):
            args = {'listfile': str(self.listfile),
                    'commands': [f'set dba 1,{self.block_id}', 'set mode edit', command]}
            with self.subTest(command=command), self.assertRaisesRegex(ToolError, 'confirm_modifications'):
                execute(args)
        self.assertEqual(self.original, self.disk_block())
        result = execute({'listfile': str(self.listfile), 'confirm_modifications': True,
                          'commands': [f'set dba 1,{self.block_id}', 'set mode edit',
                                       'set *kdbr[0].col1="X"', 'undo', 'verify']})
        self.assertIn('Verification passed', result)
        self.assertEqual(self.original, self.disk_block())

    def test_bad_column_or_checksum_never_reaches_save(self):
        with self.assertRaises(ToolError):
            set_column(dict(self.args, row_slot=0, column=99, string_value='X', dry_run=False))
        self.assertEqual(self.original, self.disk_block())
        damaged = bytearray(self.original)
        damaged[16] ^= 1
        self.install(damaged)
        with self.assertRaisesRegex(ToolError, 'verification failed'):
            set_column(dict(self.args, row_slot=0, column=1, string_value='X', dry_run=False))
        self.assertEqual(self.original, self.disk_block())

    def test_strict_verify_reparses_modified_row_before_save(self):
        row = fixtures.load_image(self.original).kdbr_data[0]
        offset = row['COL_DATA'][-1][1]
        with self.assertRaisesRegex(ToolError, 'verification failed'):
            execute({'listfile': str(self.listfile), 'confirm_modifications': True,
                     'allow_disk_writes': True,
                     'commands': [f'set dba 1,{self.block_id}', 'set mode edit',
                                  f'set offset {offset}', 'modify -h feffff',
                                  'sum apply', 'verify', 'save'], 'strict_verify': True})
        self.assertEqual(self.original, self.disk_block())

    def test_cluster_edit_and_table_filter(self):
        self.install(fixtures.make_cluster())
        self.assertIn('Found at *kdbr[19]', select_rows(dict(self.args, column=0, value='HR', table_number=1)))
        self.assertIn('Nothing', select_rows(dict(self.args, column=0, value='HR', table_number=2)))
        before = fixtures.column_values(fixtures.load_image(self.original))
        set_column(dict(self.args, row_slot=19, column=21, hex_value='41 42', dry_run=False))
        before[19][21] = '4142'
        self.assertEqual(before, fixtures.column_values(fixtures.load_image(self.disk_block())))
        with self.assertRaisesRegex(ToolError, 'Cluster-key'):
            set_column(dict(self.args, row_slot=0, column=0, string_value='X', dry_run=False))

    def test_force_and_null(self):
        image = fixtures.make_cluster()
        start = fixtures.load_image(image)._heap_edit_layout(image)['rows'][19]['start']
        struct.pack_into('<HHI', image, 68, 10, 30, 3637)
        struct.pack_into('<H', image, 84, 0x2002)
        image[start + 1] = 2
        self.install(fixtures.checksum(image))
        args = dict(self.args, row_slot=19, column=21, set_null=True, dry_run=False)
        with self.assertRaises(ToolError):
            set_column(args)
        self.assertEqual(self.original, self.disk_block())
        set_column(dict(args, force=True))
        self.assertEqual('*NULL*', fixtures.column_values(fixtures.load_image(self.disk_block()))[19][21])
        self.assertEqual(self.original[68:92], self.disk_block()[68:92])

    def test_invalid_arguments_and_read_only_command_injection(self):
        for options in ({'dry_run': 'false'}, {'force': 1}, {'row_slot': True},
                        {'hex_value': 'abc'}, {'set_null': True}):
            args = dict(self.args, row_slot=0, column=1, string_value='X')
            args.update(options)
            with self.subTest(options=options), self.assertRaises(ToolError):
                set_column(args)
        with self.assertRaises(ToolError):
            inspect_block(dict(self.args, structures=['save']))
        with self.assertRaises(ToolError):
            read_row(dict(self.args, row_slot=0, column_types='cc\nsave'))
        self.assertEqual(self.original, self.disk_block())
