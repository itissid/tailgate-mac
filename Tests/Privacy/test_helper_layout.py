"""Two-executable layout tests. Fixtures are bytes, NOT valid signed executables.

Signature callbacks are mocked: these tests establish fail-closed wiring and
byte-preserving staging, not macOS signing, XPC launch or credential continuity.
"""
import importlib.util
import io
import os
from pathlib import Path
import plistlib
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'Scripts/package-helper-layout.py'
spec = importlib.util.spec_from_file_location('helper_layout', SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class HelperLayoutTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0:
            self.skipTest('ordinary-user scratch fixtures')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.ui = self.root / 'ui'
        self.ui.write_bytes(b'SYNTHETIC-UI-A')
        self.ui.chmod(0o700)
        self.helper = self.root / 'TailgateAuthority.xpc'
        self.helper_files = {
            'Contents/Info.plist': m.helper_plist(),
            'Contents/MacOS/TailgateAuthority': b'SYNTHETIC-HELPER',
            'Contents/_CodeSignature/CodeResources': b'SYNTHETIC-SEAL',
        }
        for name, data in self.helper_files.items():
            p = self.helper / name
            p.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o700 if '/MacOS/' in name else 0o600)
        self.helper_pin = m.tree_pin(self.helper_files)
        self.verify = mock.Mock(return_value=True)

    def stage(self, output='stage', verifier=None):
        return m.stage_new_ui(self.root / output, ui_binary=self.ui,
                              ui_sha256=m.digest(self.ui.read_bytes()), helper_bundle=self.helper,
                              helper_tree_sha256=self.helper_pin,
                              verify_helper_signature=verifier or self.verify)

    def archive(self, files, extra=None):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for name, value in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(value)
                tar.addfile(info, io.BytesIO(value))
            if extra is not None:
                tar.addfile(extra)
        return stream.getvalue()

    def test_fixed_plists_and_xpc_service_shape(self):
        ui, helper = plistlib.loads(m.ui_plist()), plistlib.loads(m.helper_plist())
        self.assertEqual(ui['CFBundleIdentifier'], 'dev.tailgate.local-review')
        self.assertEqual(helper['CFBundleIdentifier'], 'dev.tailgate.local-review.authority')
        self.assertEqual(helper['CFBundleExecutable'], 'TailgateAuthority')
        self.assertEqual(helper['CFBundlePackageType'], 'XPC!')
        # A private service must join the GUI's security session to see a Keychain
        # the operator has already unlocked. It must not unlock it itself.
        self.assertEqual(helper['XPCService'], {'RunLoopType': 'NSRunLoop', 'ServiceType': 'Application',
                                                'JoinExistingSession': True})
        self.assertIs(helper['XPCService']['JoinExistingSession'], True)
        self.assertNotIn('MachServices', helper)
        self.assertNotEqual(m.UI_BINARY, m.HELPER_BINARY)

    def test_two_ui_builds_reuse_the_whole_signed_helper_exactly(self):
        first = self.stage()
        self.ui.write_bytes(b'SYNTHETIC-UI-B')
        second = self.stage('stage-b')
        self.assertNotEqual(first[m.UI_BINARY], second[m.UI_BINARY])
        for name, data in self.helper_files.items():
            self.assertEqual(first[m.HELPER_ROOT + '/' + name], data)
            self.assertEqual(second[m.HELPER_ROOT + '/' + name], data)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(m.read_layout(self.root / 'stage', ui_signed=False), first)
        self.assertFalse((self.root / 'stage' / m.UI_SEAL).exists())

    def test_pins_and_signature_callback_are_mandatory(self):
        for kwargs in [dict(ui_sha256='0' * 64), dict(helper_tree_sha256='0' * 64),
                       dict(verify_helper_signature=None), dict(verify_helper_signature=lambda _: False)]:
            args = dict(ui_binary=self.ui, ui_sha256=m.digest(self.ui.read_bytes()),
                        helper_bundle=self.helper, helper_tree_sha256=self.helper_pin,
                        verify_helper_signature=self.verify)
            args.update(kwargs)
            with self.subTest(kwargs=list(kwargs)), self.assertRaises(m.LayoutRejected):
                m.stage_new_ui(self.root / ('bad-' + str(len(list(self.root.iterdir())))), **args)
        self.assertEqual(self.verify.call_count, 0)

    def test_existing_or_overlapping_outputs_are_never_overwritten(self):
        out = self.root / 'stage'
        out.mkdir(mode=0o700)
        with self.assertRaises(m.LayoutRejected):
            self.stage()
        with self.assertRaises(m.LayoutRejected):
            m.stage_new_ui(self.helper / 'new', ui_binary=self.ui,
                           ui_sha256=m.digest(self.ui.read_bytes()), helper_bundle=self.helper,
                           helper_tree_sha256=self.helper_pin, verify_helper_signature=self.verify)

    def test_ui_source_cannot_alias_the_helper_executable(self):
        with self.assertRaises(m.LayoutRejected):
            m.stage_new_ui(self.root / 'aliased-source',
                           ui_binary=self.helper / 'Contents/MacOS/TailgateAuthority',
                           ui_sha256=m.digest(b'SYNTHETIC-HELPER'), helper_bundle=self.helper,
                           helper_tree_sha256=self.helper_pin, verify_helper_signature=self.verify)
        self.assertFalse(self.verify.called)

    def test_extra_missing_or_linked_bundle_members_are_rejected(self):
        self.stage()
        stage = self.root / 'stage'
        extra = stage / m.APP / 'Contents/extra.dylib'
        extra.write_bytes(b'UNEXPECTED')
        extra.chmod(0o600)
        with self.assertRaises(m.LayoutRejected):
            m.read_layout(stage, ui_signed=False)
        extra.unlink()
        p = stage / m.HELPER_BINARY
        original = p.read_bytes()
        p.unlink()
        with self.assertRaises(m.LayoutRejected):
            m.read_layout(stage, ui_signed=False)
        p.symlink_to(self.ui)
        with self.assertRaises(m.LayoutRejected):
            m.read_layout(stage, ui_signed=False)
        p.unlink()
        p.write_bytes(original)
        p.chmod(0o700)
        (stage / m.APP / 'Contents/extra').mkdir()
        with self.assertRaises(m.LayoutRejected):
            m.read_layout(stage, ui_signed=False)

    def test_plist_mutations_even_with_new_hash_are_rejected(self):
        for part in [m.UI_PLIST, m.HELPER_PLIST]:
            files = self.stage('plist-' + str(len(list(self.root.iterdir()))))
            # Validate byte maps directly through the archive API, avoiding ambiguity
            # over serialization: semantically changed helper fields must fail.
            info = plistlib.loads(files[part])
            info['CFBundleExecutable'] = 'Other'
            files[part] = plistlib.dumps(info, sort_keys=True)
            with self.assertRaises(m.LayoutRejected):
                m.archive_layout(self.archive(files), ui_signed=False)

    def test_archive_closed_members_traversal_links_duplicates_and_prefix_collision(self):
        files = self.stage()
        self.assertEqual(m.archive_layout(self.archive(files), ui_signed=False), files)
        extras = []
        for name, kind in [('../escape', tarfile.REGTYPE),
                           (m.APP + '/Contents/Frameworks/extra.dylib', tarfile.REGTYPE),
                           (m.HELPER_BINARY, tarfile.REGTYPE),
                           ('/absolute', tarfile.REGTYPE),
                           (m.APP + '/Contents/link', tarfile.SYMTYPE),
                           (m.APP + '/Contents/device', tarfile.CHRTYPE),
                           (m.APP + '/Contents/hard', tarfile.LNKTYPE),
                           (m.HELPER_ROOT + '-other/Contents/MacOS/Other', tarfile.REGTYPE)]:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = 'target' if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ''
            extras.append(info)
        for info in extras:
            with self.subTest(name=info.name), self.assertRaises(m.LayoutRejected):
                m.archive_layout(self.archive(files, info), ui_signed=False)
        with self.assertRaises(m.LayoutRejected):
            m.archive_layout(b'not a tar', ui_signed=False)

    def test_unprotected_files_and_hardlinks_are_rejected(self):
        p = self.helper / 'Contents/MacOS/TailgateAuthority'
        p.chmod(0o722)
        with self.assertRaises(m.LayoutRejected):
            self.stage()
        p.chmod(0o700)
        os.link(p, self.root / 'linked')
        with self.assertRaises(m.LayoutRejected):
            self.stage()

    def test_helper_seal_and_plist_are_in_the_reuse_pin(self):
        for name in ['Contents/Info.plist', 'Contents/_CodeSignature/CodeResources']:
            p = self.helper / name
            original = p.read_bytes()
            p.write_bytes(original + b'changed')
            with self.subTest(name=name), self.assertRaises(m.LayoutRejected):
                self.stage()
            p.write_bytes(original)
        self.assertFalse(self.verify.called)

    def test_parent_symlink_private_mode_and_executable_mode_are_checked(self):
        linked = self.root / 'linked-parent'
        linked.symlink_to(self.helper, target_is_directory=True)
        with self.assertRaises(m.LayoutRejected):
            m.stage_new_ui(self.root / 'linked-stage', ui_binary=linked / 'Contents/MacOS/TailgateAuthority',
                           ui_sha256=m.digest(b'SYNTHETIC-HELPER'), helper_bundle=self.helper,
                           helper_tree_sha256=self.helper_pin, verify_helper_signature=self.verify)
        p = self.helper / 'Contents/MacOS/TailgateAuthority'
        p.chmod(0o600)
        with self.assertRaises(m.LayoutRejected):
            self.stage()
        p.chmod(0o700)
        self.helper.chmod(0o755)
        with self.assertRaises(m.LayoutRejected):
            self.stage()

    def test_archive_wrong_modes_empty_missing_and_duplicate_plist_fail(self):
        files = self.stage()
        missing = dict(files)
        del missing[m.HELPER_SEAL]
        with self.assertRaises(m.LayoutRejected):
            m.archive_layout(self.archive(missing), ui_signed=False)
        empty = dict(files, **{m.UI_BINARY: b''})
        with self.assertRaises(m.LayoutRejected):
            m.archive_layout(self.archive(empty), ui_signed=False)
        duplicate = dict(files)
        duplicate[m.HELPER_PLIST] = duplicate[m.HELPER_PLIST].replace(
            b'</dict>', b'<key>CFBundleExecutable</key><string>Other</string></dict>', 1)
        with self.assertRaises(m.LayoutRejected):
            m.archive_layout(self.archive(duplicate), ui_signed=False)
        # A legitimate directory name with externally mutable permissions is
        # rejected even though extraction would otherwise overwrite its mode.
        directory = tarfile.TarInfo(m.APP)
        directory.type, directory.mode = tarfile.DIRTYPE, 0o777
        with self.assertRaises(m.LayoutRejected):
            m.archive_layout(self.archive(files, directory), ui_signed=False)

    def test_callback_failures_are_redacted_and_never_invent_verification(self):
        def broken(_):
            raise RuntimeError('synthetic-private-detail-not-to-escape')
        with self.assertRaises(m.LayoutRejected) as failure:
            self.stage(verifier=broken)
        self.assertNotIn('synthetic-private', str(failure.exception))
        with self.assertRaises(m.LayoutRejected):
            self.stage('truthy-not-true', verifier=lambda _: 'signed')

    def test_source_and_copied_helper_changes_during_verification_fail(self):
        def tamper(copy):
            (copy / 'Contents/_CodeSignature/CodeResources').write_bytes(b'REPLACED')
            return True
        with self.assertRaises(m.LayoutRejected):
            self.stage(verifier=tamper)
        def source_tamper(copy):
            (self.helper / 'Contents/_CodeSignature/CodeResources').write_bytes(b'REPLACED')
            return True
        with self.assertRaises(m.LayoutRejected):
            self.stage('source-tamper', verifier=source_tamper)

    def test_signed_layout_requires_both_independent_code_verifiers(self):
        files = self.stage()
        stage = self.root / 'stage'
        seal = stage / m.UI_SEAL
        seal.parent.mkdir(mode=0o700)
        seal.write_bytes(b'SYNTHETIC-UI-SEAL')
        seal.chmod(0o600)
        ui_verify, helper_verify = mock.Mock(return_value=True), mock.Mock(return_value=True)
        result = m.verify_signed_layout(stage, helper_tree_sha256=self.helper_pin,
                                        verify_ui_signature=ui_verify,
                                        verify_helper_signature=helper_verify)
        self.assertIn(m.UI_SEAL, result)
        self.assertEqual(ui_verify.call_args.args, (stage / m.APP,))
        self.assertEqual(helper_verify.call_args.args, (stage / m.HELPER_ROOT,))
        for ui_check, helper_check in [(None, helper_verify), (ui_verify, None),
                                       (lambda _: False, helper_verify), (ui_verify, lambda _: False)]:
            with self.assertRaises(m.LayoutRejected):
                m.verify_signed_layout(stage, helper_tree_sha256=self.helper_pin,
                                       verify_ui_signature=ui_check, verify_helper_signature=helper_check)


if __name__ == '__main__':
    unittest.main()
