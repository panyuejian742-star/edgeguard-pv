"""Independent synthetic patch/update/rollback tests; no real source files written."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

BUNDLE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('projection_patch_test',BUNDLE/'patch.py')
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class PatchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='eg-projection-patch-synth-')
        self.root=Path(self.temp.name)/'project';self.root.mkdir()
        self.bundle=Path(self.temp.name)/'package';(self.bundle/'candidate').mkdir(parents=True)
        self.origin={};self.m={'schema':'edgeguard.review_projection_patch.v1','files':{}}
        for i,rel in enumerate(mod.FILES):
            orig=('ORIGINAL:'+str(i)).encode();new=('NEW:'+str(i)).encode()
            path=self.root/rel;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(orig)
            cand=self.bundle/'candidate'/rel;cand.parent.mkdir(parents=True,exist_ok=True);cand.write_bytes(new)
            self.origin[rel]=orig
            self.m['files'][rel]={'before':hashlib.sha256(orig).hexdigest(),'after':hashlib.sha256(new).hexdigest()}
        (self.bundle/'PATCH_MANIFEST.json').write_text(json.dumps(self.m))
        self.lock=self.root/mod.PREFIX/'EdgeGuard_Integrated_Runtime_20261023/integrated_runtime.lock'
        self.lock.touch()
        self.mock_bundle=patch.object(mod,'BUNDLE',self.bundle);self.mock_bundle.start()
        self.mock_inactive=patch.object(mod,'inactive',lambda root:None);self.mock_inactive.start()
    def tearDown(self):
        self.mock_inactive.stop();self.mock_bundle.stop();self.temp.cleanup()
    def test_apply_pins_and_rollback(self):
        m=mod.package_manifest()
        self.assertEqual(mod.preflight(self.root,m),'ORIGINAL_SAFE_TO_APPLY')
        mod.apply(self.root,m)
        self.assertEqual(mod.preflight(self.root,m),'PATCHED')
        mod.rollback(self.root,m)
        self.assertEqual(mod.preflight(self.root,m),'ORIGINAL_RESTORED_AFTER_ROLLBACK')
        for rel in mod.FILES:self.assertEqual((self.root/rel).read_bytes(),self.origin[rel])
    def test_tampered_source_blocks_apply(self):
        (self.root/mod.FILES[0]).write_bytes(b'NOT_EXPECTED')
        with self.assertRaisesRegex(mod.Blocked,'EXACT_ORIGINAL_SOURCE_REQUIRED'):
            mod.apply(self.root,mod.package_manifest())
        self.assertFalse((self.bundle/'backup').exists())
    def test_rollback_refuses_unknown_file(self):
        mod.apply(self.root,mod.package_manifest())
        (self.root/mod.FILES[2]).write_bytes(b'EXTERNAL_EDIT')
        with self.assertRaisesRegex(mod.Blocked,'UNKNOWN_TARGET_BLOCKS_ROLLBACK'):
            mod.rollback(self.root,mod.package_manifest())

if __name__=='__main__':unittest.main(verbosity=2)
