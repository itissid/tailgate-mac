"""Scratch UI-rotation tests. Native signatures are mocked only in this suite.

No real app, pins, certificates, keys, processes, or Keychain are accessed. A
separate disposable signed macOS experiment is required for positive native
verification, process restart, and XPC behavior; mocks do not prove those.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rotate_helper', ROOT / 'Scripts/rotate-local-helper.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
l, m = r.layout, r.manifest


class RotateHelperTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0 or os.uname().sysname != 'Darwin':
            self.skipTest('ordinary macOS caller required for native exclusive rename')
        self.temporary = tempfile.TemporaryDirectory(prefix='tailgate-rotation-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.active, self.pins, self.artifact = [self.root / n for n in ('active', 'pins', 'artifact')]
        self.active.mkdir(mode=0o700); self.pins.mkdir(mode=0o700)
        self.cert = self.root / 'public.der'
        self.cert.write_bytes(b'SYNTHETIC-PUBLIC-CERT-NOT-A-CERTIFICATE')
        self.cert.chmod(0o600)
        self.certhash = hashlib.sha256(self.cert.read_bytes()).hexdigest()
        self.old = {l.UI_BINARY: b'UI A dummy executable', l.UI_PLIST: l.ui_plist(), l.UI_SEAL: b'UI A seal',
                    l.HELPER_BINARY: b'STABLE helper dummy executable', l.HELPER_PLIST: l.helper_plist(),
                    l.HELPER_SEAL: b'STABLE helper seal'}
        self.new = dict(self.old, **{l.UI_BINARY: b'UI B dummy executable', l.UI_SEAL: b'UI B seal'})
        old_package = self.root / 'old-package'
        l._write_tree(old_package, self.old)
        os.rename(old_package / l.APP, self.active / r.INSTALLED_APP)
        l._write_tree(self.artifact, self.new)
        self.helperpin = l.tree_pin(l._helper_subset(self.old))
        blocked = m.initial(ui_cdhash='a' * 40, certificate_sha256=self.certhash,
                            helper_sha256=l.digest(self.old[l.HELPER_BINARY]), helper_cdhash='c' * 40)
        m.begin_create(self.pins, blocked, fresh_install_verified=lambda: True)  # Fixture only.
        self.ready = m.finish(self.pins, blocked, artifacts_verified=lambda _: True, quiescent=lambda: True)
        self.verify = mock.patch.object(r, 'verify_native', return_value=True)
        self.native = self.verify.start()
        self.addCleanup(self.verify.stop)
        self.quiet = mock.Mock(return_value=True)

    def rotate(self, **changes):
        args = dict(expected_ready=self.ready, artifact_sha256=l.tree_pin(self.new),
                    approved_ui_cdhash='b' * 40, helper_tree_sha256=self.helperpin,
                    certificate_path=self.cert, certificate_sha256=self.certhash, quiescent=self.quiet)
        args.update(changes)
        return r.rotate(self.active, self.pins, self.artifact, **args)

    def assert_frozen(self):
        # The production reader checks this lock even if an earlier READY is intact.
        self.assertTrue((self.pins / r.ROTATION_LOCK).is_dir())

    def test_rotate_same_helper_preserves_bytes_and_publishes_next_generation_last(self):
        value = self.rotate()
        self.assertEqual(value, m.read_ready(self.pins))
        self.assertEqual(value['state'], 'ready')
        self.assertEqual(value['generation'], '00000000000000000002')
        self.assertEqual(value['previous_ui_cdhash'], self.ready['ui_cdhash'])
        self.assertEqual(r._installed_files(self.active), self.new)
        self.assertEqual(l.read_layout(self.artifact, ui_signed=True), self.new)
        self.assertFalse((self.pins / r.ROTATION_LOCK).exists())
        recovery = next(self.active.glob('.helper-ui-recovery-*'))
        self.assertTrue((recovery / 'previous.app').is_dir())
        self.assertGreaterEqual(self.quiet.call_count, 5)
        # Old, candidate, staged copy, final installation: both identities verified.
        self.assertEqual(self.native.call_count, 8)
        self.assertEqual({x.kwargs['identifier'] for x in self.native.call_args_list}, {l.UI_ID, l.HELPER_ID})
        self.assertEqual({x.kwargs['cdhash'] for x in self.native.call_args_list}, {'a' * 40, 'b' * 40, 'c' * 40})

    def test_no_quiescence_provider_cannot_authorize_rotation(self):
        with self.assertRaises(r.RotationRejected): self.rotate(quiescent=None)
        self.native.assert_not_called()
        self.assertEqual(m.read_ready(self.pins), self.ready)
        self.assertEqual(r._installed_files(self.active), self.old)

    def test_live_or_unconfirmed_process_state_freezes_before_installed_mutation(self):
        self.quiet.return_value = False
        with self.assertRaises(r.RotationRejected): self.rotate()
        self.assert_frozen()
        self.assertEqual(r._installed_files(self.active), self.old)
        self.assertEqual(m.read_ready(self.pins), self.ready)

    def test_existing_installer_lock_never_removed(self):
        (self.pins / r.ROTATION_LOCK).mkdir(mode=0o700)
        with self.assertRaises(r.RotationRejected): self.rotate()
        self.assert_frozen(); self.native.assert_not_called()

    def test_stale_expected_manifest_cannot_begin(self):
        wrong = dict(self.ready, ui_cdhash='d' * 40)
        with self.assertRaises(r.RotationRejected): self.rotate(expected_ready=wrong)
        self.assert_frozen(); self.native.assert_not_called()
        self.assertEqual(r._installed_files(self.active), self.old)

    def test_new_artifact_requires_independent_tree_pin(self):
        with self.assertRaises(r.RotationRejected): self.rotate(artifact_sha256='0' * 64)
        self.assert_frozen(); self.native.assert_not_called()

    def test_changed_helper_executable_and_resource_seal_are_rejected(self):
        for member in (l.HELPER_BINARY, l.HELPER_SEAL, l.HELPER_PLIST):
            with self.subTest(member=member):
                path = self.artifact / member
                original = path.read_bytes(); path.write_bytes(original + b'changed')
                changed = dict(self.new, **{member: original + b'changed'})
                with self.assertRaises(r.RotationRejected): self.rotate(artifact_sha256=l.tree_pin(changed))
                self.assertEqual(r._installed_files(self.active), self.old)
                path.write_bytes(original)
                # Test-owned recovery, never a production reset function.
                shutil.rmtree(self.pins / r.ROTATION_LOCK)
        self.native.assert_not_called()

    def test_old_signature_failure_cannot_publish_candidate(self):
        self.native.side_effect = r.RotationRejected()
        with self.assertRaises(r.RotationRejected): self.rotate()
        self.assert_frozen(); self.assertEqual(m.read_ready(self.pins), self.ready)
        self.assertEqual(r._installed_files(self.active), self.old)

    def test_interruption_after_retiring_old_app_stays_blocked_and_retains_recovery(self):
        original = r._exclusive
        count = 0
        def exclusive(*args):
            nonlocal count
            count += 1
            if count == 2: raise KeyboardInterrupt()
            original(*args)
        with mock.patch.object(r, '_exclusive', exclusive), self.assertRaises(r.RotationRejected):
            self.rotate()
        self.assert_frozen()
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)
        self.assertFalse((self.active / r.INSTALLED_APP).exists())
        recovery = next(self.active.glob('.helper-ui-recovery-*'))
        self.assertTrue((recovery / 'previous.app').is_dir())
        self.assertTrue((recovery / 'selected' / l.APP).is_dir())

    def test_installed_signature_failure_never_marks_ready(self):
        def native(bundle, **kw):
            if str(bundle).startswith(str(self.active / r.INSTALLED_APP)) and kw['cdhash'] == 'b' * 40:
                raise r.RotationRejected()
            return True
        self.native.side_effect = native
        with self.assertRaises(r.RotationRejected): self.rotate()
        self.assert_frozen()
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)
        self.assertTrue((self.pins / m.LOCK_NAME).is_dir())

    def test_missing_old_manifest_never_becomes_first_install(self):
        (self.pins / m.MANIFEST_NAME).unlink()
        with self.assertRaises(r.RotationRejected): self.rotate()
        self.assert_frozen(); self.native.assert_not_called()
        self.assertFalse((self.pins / m.MANIFEST_NAME).exists())

    def test_same_or_known_old_build_cannot_rotate(self):
        with self.assertRaises(r.RotationRejected): self.rotate(approved_ui_cdhash=self.ready['ui_cdhash'])
        self.assertEqual(m.read_ready(self.pins), self.ready)

    def test_unapproved_certificate_and_linked_artifact_fail_closed(self):
        with self.assertRaises(r.RotationRejected): self.rotate(certificate_sha256='e' * 64)
        self.native.assert_not_called()
        link = self.root / 'linked'; link.symlink_to(self.artifact)
        with self.assertRaises(r.RotationRejected):
            r.rotate(self.active, self.pins, link, expected_ready=self.ready, artifact_sha256=l.tree_pin(self.new),
                     approved_ui_cdhash='b' * 40, helper_tree_sha256=self.helperpin,
                     certificate_path=self.cert, certificate_sha256=self.certhash, quiescent=self.quiet)
        self.assert_frozen()


class NativeVerifierShapeTests(unittest.TestCase):
    """Mock native tool replies only; the standalone macOS gate uses real codesign."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cert = b'synthetic-public-certificate'
        self.leaf = hashlib.sha1(self.cert).hexdigest()
        self.cdhash = 'a' * 40
        self.identifier = l.UI_ID
        self.dr = 'identifier "' + self.identifier + '" and certificate leaf = H"' + self.leaf + '"'
        self.flags = '0x10000(runtime)'
        self.team = 'not set'
        self.entitlements = b''
        self.wrong_leaf = False
        self.extra_cert = False
        self.displayed_dr = self.dr
        self.calls = []

    def command(self, args, work):
        self.calls.append(args)
        if '--verbose=4' in args:
            return b'', ('Identifier=' + self.identifier + '\nflags=' + self.flags + '\nCDHash=' + self.cdhash + '\nTeamIdentifier=' + self.team + '\n').encode()
        if '-r-' in args: return b'', ('designated => ' + self.displayed_dr + '\n').encode()
        if '--entitlements' in args: return self.entitlements, b''
        extraction = next((a for a in args if str(a).startswith('--extract-certificates=')), None)
        if extraction:
            prefix = str(extraction).split('=', 1)[1]
            Path(prefix + '0').write_bytes(b'wrong' if self.wrong_leaf else self.cert)
            if self.extra_cert: Path(prefix + '1').write_bytes(b'extra')
        return b'', b''

    def verify(self):
        with mock.patch.object(r, '_command', self.command):
            return r.verify_native(self.root / 'Dummy.app', identifier=l.UI_ID, certificate=self.cert,
                                   cdhash='a' * 40, work=self.root)

    def test_native_calls_require_both_exact_leaf_and_build_and_never_sign(self):
        self.assertTrue(self.verify())
        verification = self.calls[0]
        self.assertEqual(verification[:5], ['/usr/bin/codesign', '--verify', '--strict', '--all-architectures', '--test-requirement'])
        self.assertEqual(verification[5], '=' + self.dr + ' and cdhash H"' + 'a' * 40 + '"')
        self.assertTrue(all('--sign' not in args and '--deep' not in args for args in self.calls))

    def test_wrong_build_identifier_team_runtime_entitlements_DR_or_certificate_denies(self):
        variants = [('cdhash', 'b' * 40), ('identifier', l.HELPER_ID), ('team', 'unexpected-team'),
                    ('flags', '0x2(adhoc)'), ('flags', '0x10002(runtime,adhoc)'),
                    ('entitlements', b'<plist><dict/></plist>'), ('displayed_dr', 'identifier "another"'),
                    ('wrong_leaf', True), ('extra_cert', True)]
        for attr, value in variants:
            with self.subTest(attr=attr, value=value):
                before = getattr(self, attr); setattr(self, attr, value)
                with self.assertRaises(r.RotationRejected): self.verify()
                setattr(self, attr, before)
                # Remove only fixture outputs produced by this test.
                for file in self.root.glob('certificate-*'): file.unlink()

    def test_tool_errors_cannot_leak_underlying_paths_or_text(self):
        with mock.patch.object(r, '_command', side_effect=RuntimeError('synthetic-private-material-do-not-echo')):
            with self.assertRaises(r.RotationRejected) as result:
                r.verify_native(self.root / 'Dummy.app', identifier=l.UI_ID, certificate=self.cert,
                                cdhash='a' * 40, work=self.root)
        self.assertNotIn('synthetic-private', str(result.exception))


if __name__ == '__main__':
    unittest.main()
