"""Storage path regressions: system temp aliases are not owned symlinks."""
import tempfile
import unittest
from pathlib import Path
from qoder_proxy_slots import SlotStore, SlotStoreError


class TemporaryPathTests(unittest.TestCase):
    def test_native_temp_root(self):
        with tempfile.TemporaryDirectory() as root:
            store = SlotStore(root)
            try:
                self.assertTrue(store.directory.is_dir())
                self.assertEqual(store.directory.resolve(),
                                 Path(root).resolve() / '.egress')
            finally:
                store.close()

    def test_account_directory_alias_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root).resolve()
            (base / 'real').mkdir()
            (base / 'alias').symlink_to(base / 'real', target_is_directory=True)
            with self.assertRaisesRegex(SlotStoreError, 'unsafe_path'):
                SlotStore(base / 'alias')
            self.assertFalse((base / 'real' / '.egress').exists())

    def test_private_directory_alias_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root).resolve()
            (base / 'elsewhere').mkdir()
            (base / '.egress').symlink_to(base / 'elsewhere', target_is_directory=True)
            with self.assertRaisesRegex(SlotStoreError, 'unsafe_path'):
                SlotStore(base)
            self.assertEqual(list((base / 'elsewhere').iterdir()), [])


if __name__ == '__main__':
    unittest.main()
