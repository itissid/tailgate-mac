"""First-split installer tests: scratch home only, native signatures mocked.

No user app, operator keys, login Keychain/items, journals, or real installation
are read or mutated. Native signed disposal gate is separate; these tests prove
cutover/pinning/failure behavior, not code-signature authenticity or XPC/Touch ID.
"""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('install_readonly', ROOT / 'Scripts/install-readonly-helper.py')
i = importlib.util.module_from_spec(spec)
spec.loader.exec_module(i)
l, m = i.layout, i.manifest


class ReadonlyInstallTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0 or os.uname().sysname != 'Darwin':
            self.skipTest('ordinary macOS caller required for native no-replace rename')
        self.temporary = tempfile.TemporaryDirectory(prefix='tailgate-readonly-install-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.root.chmod(0o700)
        self.home = self.root / 'home'
        self.active = self.home / 'Applications'
        self.pins = self.home / 'Library/Application Support/TailgateLocal'
        self.active.mkdir(parents=True, mode=0o700)
        self.pins.mkdir(parents=True, mode=0o700)
        self.app = self.active / i.APP_NAME
        self.old = {'Contents/Info.plist': l.ui_plist(),
                    'Contents/MacOS/TailgateReview': b'LEGACY DUMMY UI',
                    'Contents/_CodeSignature/CodeResources': b'LEGACY DUMMY SEAL'}
        for name, data in self.old.items():
            i.legacy.package.write_file(self.app / name, data, executable='/MacOS/' in name)
        self.cert = self.root / 'public.der'
        self.cert.write_bytes(b'DUMMY PUBLIC DER FOR MOCK VERIFIER ONLY')
        self.cert.chmod(0o600)
        self.certhash = l.digest(self.cert.read_bytes())
        self.old_pin = {'version': 1, 'certificate_sha256': self.certhash, 'cdhash': 'a' * 40}
        self.pin_data = i.canonical(self.old_pin)
        (self.pins / i.PIN_NAME).write_bytes(self.pin_data)
        (self.pins / i.PIN_NAME).chmod(0o600)
        self.files = {l.UI_BINARY: b'NEW DUMMY READONLY UI', l.UI_PLIST: l.ui_plist(),
                      l.UI_SEAL: b'NEW DUMMY UI SEAL', l.HELPER_BINARY: b'DUMMY READONLY HELPER',
                      l.HELPER_PLIST: l.helper_plist(), l.HELPER_SEAL: b'DUMMY HELPER SEAL'}
        package = self.root / 'release'
        l._write_tree(package, self.files)
        self.artifact = package / l.APP
        self.receipt = dict(format=1, intent='first-helper-read-only', reviewed_commit='f' * 40,
            artifact_sha256=l.tree_pin(self.files), certificate_sha256=self.certhash,
            ui_cdhash='b' * 40, helper_cdhash='c' * 40,
            helper_sha256=l.digest(self.files[l.HELPER_BINARY]),
            helper_tree_sha256=l.tree_pin(l._helper_subset(self.files)), legacy_ui_cdhash='a' * 40,
            legacy_tree_sha256=i.old_tree(self.old), legacy_pin_sha256=l.digest(self.pin_data))
        self.receipt_path = self.root / 'review.json'
        self.args = types.SimpleNamespace(artifact=str(self.artifact), artifact_sha256=l.tree_pin(self.files),
            certificate=str(self.cert), certificate_sha256=self.certhash,
            receipt=str(self.receipt_path), reviewed_commit='f' * 40,
            install_readonly_helper=True, quiescent=True)
        self.update_receipt()
        self.native = self.patch(i.rotation, 'verify_native', return_value=True)
        self.command = self.patch(i.rotation, '_command', return_value=(b'/sbin/launchd\n/usr/bin/python3\n', b''))
        self.patch(i.legacy, 'home', return_value=self.home)
        # Only console ownership is a production preflight outside scratch.
        # Test the complete installer without consulting that live session.
        actual_stat = os.stat
        self.patch(i.os, 'stat', side_effect=lambda path, *a, **kw:
            types.SimpleNamespace(st_uid=os.getuid()) if path == '/dev/console' else actual_stat(path, *a, **kw))

    def patch(self, obj, name, **kwargs):
        p = mock.patch.object(obj, name, **kwargs)
        value = p.start()
        self.addCleanup(p.stop)
        return value

    def update_receipt(self):
        data = i.canonical(self.receipt)
        self.receipt_path.write_bytes(data)
        self.receipt_path.chmod(0o600)
        self.args.receipt_sha256 = l.digest(data)

    def install(self, **changes):
        args = types.SimpleNamespace(**{**vars(self.args), **changes})
        return i.install(args)

    def frozen(self):
        self.assertTrue((self.pins / i.INSTALL_LOCK).is_dir())

    def untouched(self):
        self.assertEqual(i.legacy.installed_files(self.app), self.old)
        self.assertEqual((self.pins / i.PIN_NAME).read_bytes(), self.pin_data)
        self.assertFalse((self.pins / m.MANIFEST_NAME).exists())

    def test_success_first_helper_not_first_install_retains_exact_legacy_and_no_admission(self):
        # Fake unrelated history is deliberately opaque: no attempt to interpret it.
        opaque = self.pins / 'legacy-journal-DO-NOT-READ'
        opaque.write_bytes(b'UNKNOWN HISTORY MUST NOT BE PARSED')
        opaque.chmod(0)
        out = self.install()
        self.assertEqual(out['status'], 'installed-readonly-helper')
        self.assertEqual(out['reviewed_commit'], self.args.reviewed_commit)
        self.assertEqual(i.app_files(self.app), self.files)
        ready = m.read_ready(self.pins)
        self.assertEqual(ready['state'], 'ready')
        self.assertEqual(ready['generation'], '00000000000000000001')
        self.assertIsNone(ready['previous_ui_cdhash'])
        self.assertFalse((self.pins / i.INSTALL_LOCK).exists())
        self.assertFalse((self.pins / i.PIN_NAME).exists())
        recovery = Path(out['recovery_directory'])
        self.assertEqual(i.legacy.installed_files(recovery / 'previous.app'), self.old)
        self.assertEqual((recovery / 'previous-pin.json').read_bytes(), self.pin_data)
        self.assertEqual(json.loads((recovery / 'review.json').read_bytes()), self.receipt)
        self.assertEqual(set(p.name for p in self.pins.iterdir()), {m.MANIFEST_NAME, opaque.name})
        self.assertEqual(opaque.stat().st_mode & 0o777, 0)
        opaque.chmod(0o600)
        self.assertEqual(opaque.read_bytes(), b'UNKNOWN HISTORY MUST NOT BE PARSED')
        self.assertEqual(set(x.kwargs['identifier'] for x in self.native.call_args_list), {l.UI_ID, l.HELPER_ID})
        self.assertEqual(set(x.kwargs['cdhash'] for x in self.native.call_args_list), {'a' * 40, 'b' * 40, 'c' * 40})
        self.assertGreaterEqual(self.command.call_count, 8)
        self.assertTrue(all(x.args[0] == ['/bin/ps', '-axww', '-o', 'comm='] for x in self.command.call_args_list))

    def test_wrong_independent_artifact_pin_rejected_before_destination_mutation(self):
        with self.assertRaises(Exception): self.install(artifact_sha256='0' * 64)
        self.untouched(); self.native.assert_not_called()
        self.assertFalse((self.pins / i.INSTALL_LOCK).exists())

    def test_wrong_receipt_pin_is_not_self_authenticated(self):
        with self.assertRaises(Exception): self.install(receipt_sha256='0' * 64)
        self.untouched(); self.native.assert_not_called()

    def test_fixed_reviewed_commit_required(self):
        with self.assertRaises(Exception): self.install(reviewed_commit='e' * 40)
        self.untouched(); self.native.assert_not_called()

    def test_exact_readonly_intent_required(self):
        self.receipt['intent'] = 'fresh-authority'
        self.update_receipt()
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_no_write_admission_fields_accepted(self):
        self.receipt['allow_writes'] = True
        self.update_receipt()
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_duplicate_receipt_fields_rejected_even_with_new_pin(self):
        data = i.canonical(self.receipt).replace(b'{', b'{"format":1,', 1)
        self.receipt_path.write_bytes(data); self.args.receipt_sha256 = l.digest(data)
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_noncanonical_receipt_rejected(self):
        data = json.dumps(self.receipt, indent=2).encode()
        self.receipt_path.write_bytes(data); self.args.receipt_sha256 = l.digest(data)
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_certificate_sha256_cannot_be_taken_from_bundle(self):
        self.cert.write_bytes(b'WRONG PUBLIC LEAF')
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_changed_artifact_rejected_before_native_verification(self):
        path = self.artifact / 'Contents/MacOS/TailgateReview'
        path.write_bytes(b'CHANGED')
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_changed_helper_tree_rejected_even_if_whole_app_pin_updated(self):
        self.receipt['helper_tree_sha256'] = '0' * 64
        self.update_receipt()
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_changed_helper_executable_pin_rejected(self):
        self.receipt['helper_sha256'] = '0' * 64
        self.update_receipt()
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_native_preflight_failure_never_reaches_destination(self):
        self.native.side_effect = ValueError('mock native failure')
        with self.assertRaises(Exception): self.install()
        self.untouched()
        self.assertFalse((self.pins / i.INSTALL_LOCK).exists())

    def test_existing_install_lock_never_removed(self):
        (self.pins / i.INSTALL_LOCK).mkdir(mode=0o700)
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.untouched()

    def test_existing_helper_manifest_not_first_install_or_repair(self):
        (self.pins / m.MANIFEST_NAME).write_bytes(b'EXISTING EVEN IF MALFORMED')
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen()
        self.assertEqual((self.pins / m.MANIFEST_NAME).read_bytes(), b'EXISTING EVEN IF MALFORMED')
        self.assertEqual(i.legacy.installed_files(self.app), self.old)

    def test_existing_manifest_lock_never_removed(self):
        (self.pins / m.LOCK_NAME).mkdir(mode=0o700)
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.untouched()
        self.assertTrue((self.pins / m.LOCK_NAME).is_dir())

    def test_absent_legacy_pin_never_adopted(self):
        (self.pins / i.PIN_NAME).unlink()
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.assertFalse((self.pins / m.MANIFEST_NAME).exists())

    def test_legacy_build_pin_must_match_reviewed_receipt(self):
        self.receipt['legacy_ui_cdhash'] = 'd' * 40; self.update_receipt()
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.untouched()

    def test_legacy_tree_must_match_reviewed_receipt(self):
        self.receipt['legacy_tree_sha256'] = '0' * 64; self.update_receipt()
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.untouched()

    def test_legacy_pin_bytes_must_match_reviewed_receipt(self):
        (self.pins / i.PIN_NAME).write_bytes(json.dumps(self.old_pin, indent=2).encode())
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen(); self.assertFalse((self.pins / m.MANIFEST_NAME).exists())

    def test_legacy_native_failure_retains_recovery_and_lock(self):
        def verifier(path, **kw):
            if kw['cdhash'] == 'a' * 40: raise ValueError('mock legacy signature failure')
            return True
        self.native.side_effect = verifier
        with self.assertRaises(i.InstallRejected) as caught: self.install()
        self.assertIsNotNone(caught.exception.recovery)
        self.frozen(); self.untouched()

    def test_both_role_process_names_block_preflight(self):
        for role in ('TailgateReview', 'TailgateAuthority'):
            with self.subTest(role=role):
                self.command.return_value = (('/sbin/launchd\n/private/unrelated/' + role + '\n').encode(), b'')
                with self.assertRaises(Exception): self.install()
                self.untouched()
                self.assertFalse((self.pins / i.INSTALL_LOCK).exists())

    def test_empty_or_failed_process_discovery_denies(self):
        self.command.return_value = (b'', b'')
        with self.assertRaises(Exception): self.install()
        self.untouched()
        self.command.side_effect = RuntimeError('ps failure')
        with self.assertRaises(Exception): self.install()
        self.untouched()

    def test_live_role_after_blocked_never_retires_legacy(self):
        real = m.begin_readonly_create
        def create(*a, **kw):
            result = real(*a, **kw)
            self.command.return_value = (b'/private/elsewhere/TailgateAuthority\n', b'')
            return result
        self.patch(m, 'begin_readonly_create', side_effect=create)
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen()
        parent = m._parent(self.pins)
        try:
            self.assertEqual(m._read(parent)['state'], 'blocked')
        finally:
            os.close(parent)
        self.assertEqual(i.legacy.installed_files(self.app), self.old)
        self.assertEqual((self.pins / i.PIN_NAME).read_bytes(), self.pin_data)

    def test_interruption_after_pin_retirement_never_publishes_ready(self):
        actual = i.rotation._exclusive
        def exclusive(*args):
            if args[1] == i.APP_NAME: raise KeyboardInterrupt()
            return actual(*args)
        self.patch(i.rotation, '_exclusive', side_effect=exclusive)
        with self.assertRaises(i.InstallRejected) as caught: self.install()
        self.frozen()
        self.assertFalse((self.pins / i.PIN_NAME).exists())
        self.assertEqual(i.legacy.installed_files(self.app), self.old)
        self.assertEqual((Path(caught.exception.recovery) / 'previous-pin.json').read_bytes(), self.pin_data)
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_interruption_after_app_retirement_retains_app_and_pin(self):
        actual = i.rotation._exclusive
        def exclusive(*args):
            if args[1] == l.APP: raise KeyboardInterrupt()
            return actual(*args)
        self.patch(i.rotation, '_exclusive', side_effect=exclusive)
        with self.assertRaises(i.InstallRejected) as caught: self.install()
        self.frozen(); self.assertFalse(self.app.exists())
        recovery = Path(caught.exception.recovery)
        self.assertEqual(i.legacy.installed_files(recovery / 'previous.app'), self.old)
        self.assertEqual((recovery / 'previous-pin.json').read_bytes(), self.pin_data)
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_final_installed_native_failure_stays_blocked(self):
        def verifier(path, **kw):
            if str(path).startswith(str(self.app)) and kw['cdhash'] == 'b' * 40:
                raise ValueError('mock final signature failure')
            return True
        self.native.side_effect = verifier
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen()
        self.assertEqual(i.app_files(self.app), self.files)
        self.assertTrue((self.pins / m.LOCK_NAME).exists())
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_final_artifact_mutation_stays_blocked(self):
        real = m.finish
        def finish(*args, **kwargs):
            (self.artifact / 'Contents/_CodeSignature/CodeResources').write_bytes(b'MUTATION')
            return real(*args, **kwargs)
        self.patch(m, 'finish', side_effect=finish)
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen()
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_symlink_artifact_component_denied(self):
        path = self.artifact / 'Contents/MacOS/TailgateReview'
        path.unlink(); path.symlink_to(self.cert)
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_symlink_legacy_pin_denied(self):
        (self.pins / i.PIN_NAME).unlink(); (self.pins / i.PIN_NAME).symlink_to(self.cert)
        with self.assertRaises(i.InstallRejected): self.install()
        self.frozen()
        self.assertFalse((self.pins / m.MANIFEST_NAME).exists())

    def test_extra_artifact_file_denied(self):
        (self.artifact / 'Contents/extra').write_bytes(b'EXTRA')
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_world_writable_artifact_ancestor_denied(self):
        self.artifact.parent.chmod(0o777)
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_hardlinked_artifact_file_denied(self):
        os.link(self.artifact / 'Contents/MacOS/TailgateReview', self.root / 'hardlink')
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_manifest_entry_point_requires_verified_readonly_callback(self):
        blocked = m.initial(ui_cdhash='b' * 40, certificate_sha256=self.certhash,
                            helper_sha256='d' * 64, helper_cdhash='c' * 40)
        with self.assertRaises(m.ManifestRejected):
            m.begin_readonly_create(self.pins, blocked, readonly_release_verified=lambda: False)
        self.assertFalse((self.pins / m.MANIFEST_NAME).exists())
        self.assertTrue((self.pins / m.LOCK_NAME).is_dir())

    def test_explicit_operator_intent_and_quiescence_required(self):
        with self.assertRaises(Exception): self.install(install_readonly_helper=False)
        with self.assertRaises(Exception): self.install(quiescent=False)
        self.untouched(); self.native.assert_not_called()

    def test_cli_has_no_home_write_admission_fallback_or_signer_override(self):
        source = (ROOT / 'Scripts/install-readonly-helper.py').read_text()
        for option in ('--home', '--allow-writes', '--fresh', '--force', '--identity', '--keychain'):
            self.assertNotIn("'" + option + "'", source)
        args = i.invocation(['--artifact', str(self.artifact), '--artifact-sha256', self.args.artifact_sha256,
            '--certificate', str(self.cert), '--certificate-sha256', self.certhash,
            '--receipt', str(self.receipt_path), '--receipt-sha256', self.args.receipt_sha256,
            '--reviewed-commit', self.args.reviewed_commit, '--install-readonly-helper', '--quiescent'])
        self.assertTrue(args.install_readonly_helper)
        self.assertEqual(args.reviewed_commit, self.args.reviewed_commit)


if __name__ == '__main__':
    unittest.main()
