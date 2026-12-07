"""Bounded correction, scratch only: no operator app/key/store/install/launch.

Synthetic bytes/receipts and mocked signature success establish protocol, pins,
cutover and failure behavior, NOT authenticity or source/binary provenance.
Separate tests use the actual native verifier to reject unsigned UI/helper bytes.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('session_correction', ROOT / 'Scripts/correct-e4faa53-reader-session.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
b, l, m = c.base, c.layout, c.manifest
ACTUAL_NATIVE = b.rotation.verify_native
ACTUAL_QUIESCENT = b.quiescent


class SessionCorrectionTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0 or os.uname().sysname != 'Darwin':
            self.skipTest('ordinary macOS scratch fixture; native no-replace rename')
        self.tmp = tempfile.TemporaryDirectory(prefix='tailgate-session-correction-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.home = self.root / 'home'
        self.active = self.home / 'Applications'
        self.pins = self.home / 'Library/Application Support/TailgateLocal'
        self.active.mkdir(parents=True, mode=0o700); self.pins.mkdir(parents=True, mode=0o700)
        self.app = self.active / b.APP_NAME
        self.old_files = {l.UI_BINARY: b'OLD UI', l.UI_PLIST: l.ui_plist(), l.UI_SEAL: b'OLD UI SEAL',
            l.HELPER_BINARY: b'OLD HELPER', l.HELPER_PLIST: l.plistlib.dumps(c.OLD_HELPER_INFO, sort_keys=True),
            l.HELPER_SEAL: b'OLD HELPER SEAL'}
        self.new_files = dict(self.old_files, **{l.UI_BINARY: b'NEW UI', l.UI_SEAL: b'NEW UI SEAL',
            l.HELPER_BINARY: b'NEW HELPER', l.HELPER_PLIST: l.helper_plist(), l.HELPER_SEAL: b'NEW HELPER SEAL'})
        old_stage = self.root / 'old-stage'
        l._write_tree(old_stage, self.old_files)
        os.rename(old_stage / l.APP, self.app)
        target = self.root / 'release'
        l._write_tree(target, self.new_files)
        self.artifact = target / l.APP
        self.cert = self.root / 'public.der'
        self.cert.write_bytes(b'SYNTHETIC PUBLIC DER ONLY'); self.cert.chmod(0o600)
        self.certhash = l.digest(self.cert.read_bytes())
        self.identity = hashlib.sha1(self.cert.read_bytes()).hexdigest()
        self.old_record = self.build(self.old_files, c.SOURCE_COMMIT, 'a' * 40, 'b' * 40)
        self.new_record = self.build(self.new_files, 'f' * 40, 'c' * 40, 'd' * 40)
        self.ready = dict(m.initial(ui_cdhash='a' * 40, certificate_sha256=self.certhash,
            helper_sha256=self.old_record['helper_sha256'], helper_cdhash='b' * 40), state='ready')
        self.manifest_bytes = m.canonical(self.ready)
        (self.pins / m.MANIFEST_NAME).write_bytes(self.manifest_bytes)
        (self.pins / m.MANIFEST_NAME).chmod(0o600)
        self.args = types.SimpleNamespace(artifact=str(self.artifact), artifact_sha256=l.tree_pin(self.new_files),
            source_receipt=str(self.root / 'source.json'), target_receipt=str(self.root / 'target.json'),
            approval=str(self.root / 'approval.json'), reviewed_target_commit='f' * 40,
            certificate=str(self.cert), certificate_sha256=self.certhash,
            accept_fresh_reader_entry=True, quiescent=True)
        self.approval = dict(format=1, intent=c.INTENT, source_commit=c.SOURCE_COMMIT,
            target_commit='f' * 40, source_namespace=c.SOURCE_NAMESPACE, target_namespace=c.TARGET_NAMESPACE,
            setup_account=c.SETUP_ACCOUNT, fresh_entry_required=True, certificate_sha256=self.certhash,
            source_manifest_sha256=l.digest(self.manifest_bytes))
        self.update_receipts()
        self.native = self.patch(b.rotation, 'verify_native', return_value=True)
        self.quiet = self.patch(b, 'quiescent', return_value=True)
        self.patch(b.legacy, 'home', return_value=self.home)
        self.patch(c.package, 'macho_payload', side_effect=lambda data: l.digest(b'payload:' + data))
        actual_stat = os.stat
        self.patch(c.os, 'stat', side_effect=lambda path, *a, **kw:
            types.SimpleNamespace(st_uid=os.getuid()) if path == '/dev/console' else actual_stat(path, *a, **kw))

    def patch(self, obj, name, **kw):
        p = mock.patch.object(obj, name, **kw); value = p.start(); self.addCleanup(p.stop); return value

    def build(self, files, commit, ui, helper):
        value = {name: l.digest(('synthetic:' + name).encode()) for name in c.BUILD_FIELDS if name.endswith('sha256')}
        value.update(format=1, mode='signed-readonly-helper', commit=commit, toolchain='SYNTHETIC TEST ONLY',
            helper_reused=False, identity=self.identity, certificate_sha256=self.certhash,
            package_manifest_sha256=c.package.PACKAGE_SHA256, artifact_sha256=l.tree_pin(files),
            helper_tree_sha256=l.tree_pin(l._helper_subset(files)), ui_cdhash=ui, helper_cdhash=helper,
            ui_requirement=c.package.requirement(l.UI_ID, self.identity),
            helper_requirement=c.package.requirement(l.HELPER_ID, self.identity))
        for role, binary in c.package.BINARIES.items():
            value[role + '_sha256'] = l.digest(files[binary])
            value[role + '_payload_sha256'] = l.digest(b'payload:' + files[binary])
        return value

    def write_json(self, path, value):
        data = b.canonical(value); Path(path).write_bytes(data); Path(path).chmod(0o600)
        return l.digest(data)

    def update_receipts(self):
        self.args.source_receipt_sha256 = self.write_json(self.args.source_receipt, self.old_record)
        self.approval['source_receipt_sha256'] = self.args.source_receipt_sha256
        self.approval['target_receipt_sha256'] = self.write_json(self.args.target_receipt, self.new_record)
        self.args.approval_sha256 = self.write_json(self.args.approval, self.approval)

    def install(self, **changes):
        return c.install(types.SimpleNamespace(**{**vars(self.args), **changes}))

    def untouched(self):
        self.assertEqual(c._app(self.app, joined=False), self.old_files)
        self.assertEqual((self.pins / m.MANIFEST_NAME).read_bytes(), self.manifest_bytes)

    def frozen(self):
        self.assertTrue((self.pins / b.INSTALL_LOCK).is_dir())

    def test_exact_initial_split_to_generation_two_without_old_store_access(self):
        opaque = self.pins / 'opaque-history-DO-NOT-READ'
        opaque.write_bytes(b'UNRESOLVED HISTORY IS NOT INTERPRETED'); opaque.chmod(0)
        out = self.install()
        self.assertEqual(out['status'], c.INTENT)
        ready = m.read_ready(self.pins)
        self.assertEqual(ready['generation'], '00000000000000000002')
        self.assertEqual(ready['previous_ui_cdhash'], self.ready['ui_cdhash'])
        self.assertEqual(ready['helper_cdhash'], self.new_record['helper_cdhash'])
        self.assertEqual(ready['helper_sha256'], self.new_record['helper_sha256'])
        self.assertEqual(c._app(self.app, joined=True), self.new_files)
        recovery = Path(out['recovery_directory'])
        self.assertEqual(c._app(recovery / 'previous.app', joined=False), self.old_files)
        self.assertEqual((recovery / 'previous-manifest.json').read_bytes(), self.manifest_bytes)
        self.assertEqual(set(p.name for p in self.pins.iterdir()), {m.MANIFEST_NAME, opaque.name})
        self.assertEqual(opaque.stat().st_mode & 0o777, 0)
        opaque.chmod(0o600); self.assertEqual(opaque.read_bytes(), b'UNRESOLVED HISTORY IS NOT INTERPRETED')
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())
        self.assertGreaterEqual(self.quiet.call_count, 9)
        self.assertEqual(self.native.call_count, 20)
        self.assertEqual({x.kwargs['cdhash'] for x in self.native.call_args_list}, {'a' * 40, 'b' * 40, 'c' * 40, 'd' * 40})
        self.assertEqual({x.kwargs['identifier'] for x in self.native.call_args_list}, {l.UI_ID, l.HELPER_ID})

    def test_repeat_oneoff_denied_without_freezing_completed_target(self):
        self.install()
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())
        self.assertEqual(m.read_ready(self.pins)['generation'], '00000000000000000002')

    def test_other_source_commit_denied_even_if_all_receipts_repinned(self):
        self.old_record['commit'] = 'e' * 40; self.approval['source_commit'] = 'e' * 40; self.update_receipts()
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_approval_pin_not_discovered_from_its_contents(self):
        with self.assertRaises(b.InstallRejected): self.install(approval_sha256='0' * 64)
        self.untouched(); self.native.assert_not_called()

    def test_original_build_receipt_requires_independent_pin(self):
        with self.assertRaises(b.InstallRejected): self.install(source_receipt_sha256='0' * 64)
        self.untouched(); self.native.assert_not_called()

    def test_free_form_unpinned_target_commit_not_sufficient(self):
        with self.assertRaises(b.InstallRejected): self.install(reviewed_target_commit='e' * 40)
        self.untouched(); self.native.assert_not_called()
        self.new_record['commit'] = 'e' * 40
        self.write_json(self.args.target_receipt, self.new_record)  # Approval is intentionally NOT repinned.
        with self.assertRaises(b.InstallRejected): self.install(reviewed_target_commit='e' * 40)
        self.untouched(); self.native.assert_not_called()

    def test_target_namespace_and_account_fixed_not_operator_selectable(self):
        for field, bad in [('target_namespace', c.SOURCE_NAMESPACE), ('setup_account', 'other-account'),
                           ('source_namespace', 'arbitrary-predecessor')]:
            with self.subTest(field=field):
                original = self.approval[field]; self.approval[field] = bad; self.update_receipts()
                with self.assertRaises(b.InstallRejected): self.install()
                self.untouched(); self.native.assert_not_called()
                self.approval[field] = original

    def test_fresh_entry_and_quiescence_explicit_not_implied_by_receipt(self):
        for changes in ({'accept_fresh_reader_entry': False}, {'quiescent': False}):
            with self.assertRaises(b.InstallRejected): self.install(**changes)
        self.untouched(); self.native.assert_not_called()
        self.approval['fresh_entry_required'] = False; self.update_receipts()
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched()

    def test_wrong_independent_public_certificate_denied(self):
        self.cert.write_bytes(b'OTHER PUBLIC CERTIFICATE')
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_other_source_manifest_build_denied(self):
        (self.pins / m.MANIFEST_NAME).write_bytes(m.canonical(dict(self.ready, ui_cdhash='e' * 40)))
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_source_must_be_initial_ready_not_later_generation(self):
        value = dict(self.ready, generation='00000000000000000002', previous_ui_cdhash='e' * 40)
        (self.pins / m.MANIFEST_NAME).write_bytes(m.canonical(value))
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_blocked_source_is_not_missing_manifest_repair(self):
        (self.pins / m.MANIFEST_NAME).write_bytes(m.canonical(dict(self.ready, state='blocked')))
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_missing_source_manifest_is_not_first_install(self):
        (self.pins / m.MANIFEST_NAME).unlink()
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_preexisting_install_or_manifest_lock_never_removed(self):
        for lock in (b.INSTALL_LOCK, m.LOCK_NAME):
            with self.subTest(lock=lock):
                p = self.pins / lock; p.mkdir(mode=0o700)
                with self.assertRaises(b.InstallRejected): self.install()
                self.assertTrue(p.is_dir()); self.untouched()
                p.rmdir()  # Test-owned fixture only.

    def test_residual_legacy_install_pin_denies_without_reading_it(self):
        path = self.pins / b.PIN_NAME; path.write_bytes(b'DO NOT PARSE'); path.chmod(0)
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertEqual(path.stat().st_mode & 0o777, 0)
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())
        self.untouched()

    def test_wrong_source_signed_tree_never_replaced(self):
        (self.app / 'Contents/MacOS/TailgateReview').write_bytes(b'OTHER UI')
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen()
        self.assertEqual((self.pins / m.MANIFEST_NAME).read_bytes(), self.manifest_bytes)

    def test_mismatched_target_helper_pin_even_with_repinned_approval_denied(self):
        self.new_record['helper_sha256'] = '0' * 64; self.update_receipts()
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_mismatched_target_helper_tree_denied(self):
        self.new_record['helper_tree_sha256'] = '0' * 64; self.update_receipts()
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_mismatched_target_helper_cdhash_checked_by_native_verifier(self):
        self.new_record['helper_cdhash'] = 'e' * 40; self.update_receipts()
        self.native.side_effect = lambda path, **kw: kw['cdhash'] != 'e' * 40
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched()
        self.assertIn('e' * 40, [x.kwargs['cdhash'] for x in self.native.call_args_list])

    def test_reusing_original_helper_is_not_a_namespace_transition(self):
        self.new_record['helper_reused'] = True; self.update_receipts()
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_target_requires_exact_joined_plist_not_historical_shape(self):
        (self.artifact / 'Contents/XPCServices/TailgateAuthority.xpc/Contents/Info.plist').write_bytes(self.old_files[l.HELPER_PLIST])
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_source_requires_exact_historical_plist(self):
        (self.app / 'Contents/XPCServices/TailgateAuthority.xpc/Contents/Info.plist').write_bytes(self.new_files[l.HELPER_PLIST])
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen()
        self.assertEqual((self.pins / m.MANIFEST_NAME).read_bytes(), self.manifest_bytes)

    def test_open_form_role_discovery_denies_before_destination_mutation(self):
        for role in ('TailgateReview', 'TailgateAuthority'):
            with self.subTest(role=role), mock.patch.object(b.rotation, '_command', return_value=(
                ('/sbin/launchd\n/private/elsewhere/' + role + '\n').encode(), b'')):
                self.quiet.side_effect = ACTUAL_QUIESCENT
                with self.assertRaises(b.InstallRejected): self.install()
                self.untouched(); self.assertFalse((self.pins / b.INSTALL_LOCK).exists())
                self.native.assert_not_called()

    def test_failed_process_discovery_is_not_quiescence(self):
        self.quiet.side_effect = RuntimeError('synthetic ps failure')
        with self.assertRaises(RuntimeError): self.install()
        self.untouched(); self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_false_process_discovery_is_not_quiescence(self):
        self.quiet.return_value = False
        with self.assertRaises(b.InstallRejected): self.install()
        self.untouched(); self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_source_manifest_requires_exact_retained_canonical_bytes(self):
        (self.pins / m.MANIFEST_NAME).write_bytes(json.dumps(self.ready, indent=2).encode())
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_atomic_manifest_publication_failure_freezes_without_app_rename(self):
        self.patch(m, '_publish', side_effect=OSError('synthetic publication failure'))
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen(); self.untouched()
        self.assertTrue((self.pins / m.LOCK_NAME).is_dir())

    def test_interruption_after_blocked_before_retirement_retains_old_app(self):
        self.patch(b.rotation, '_exclusive', side_effect=KeyboardInterrupt())
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen(); self.assertEqual(c._app(self.app, joined=False), self.old_files)
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_role_reappearing_after_blocked_does_not_retire_original_app(self):
        real = m._transaction
        def transaction(*a, **kw):
            result = real(*a, **kw)
            self.quiet.side_effect = b.InstallRejected()
            return result
        self.patch(m, '_transaction', side_effect=transaction)
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen(); self.assertEqual(c._app(self.app, joined=False), self.old_files)
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_interruption_after_retirement_retains_original_app_manifest_and_block(self):
        actual = b.rotation._exclusive
        def exclusive(*args):
            if args[1] == l.APP: raise KeyboardInterrupt()
            return actual(*args)
        self.patch(b.rotation, '_exclusive', side_effect=exclusive)
        with self.assertRaises(b.InstallRejected) as caught: self.install()
        self.frozen(); self.assertFalse(self.app.exists())
        recovery = Path(caught.exception.recovery)
        self.assertEqual(c._app(recovery / 'previous.app', joined=False), self.old_files)
        self.assertEqual((recovery / 'previous-manifest.json').read_bytes(), self.manifest_bytes)
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_final_signature_failure_does_not_publish_ready(self):
        def verify(path, **kw):
            if str(path).startswith(str(self.app)) and kw['cdhash'] == self.new_record['ui_cdhash']: return False
            return True
        self.native.side_effect = verify
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen(); self.assertEqual(c._app(self.app, joined=True), self.new_files)
        self.assertTrue((self.pins / m.LOCK_NAME).is_dir())
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_artifact_mutated_during_cutover_cannot_publish_ready(self):
        real = m.finish
        def finish(*a, **kw):
            (self.artifact / 'Contents/_CodeSignature/CodeResources').write_bytes(b'MUTATED')
            return real(*a, **kw)
        self.patch(m, 'finish', side_effect=finish)
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen()
        with self.assertRaises(m.ManifestRejected): m.read_ready(self.pins)

    def test_quiescence_loss_after_ready_still_retains_shared_runtime_lock(self):
        real = m.finish
        def finish(*a, **kw):
            result = real(*a, **kw)
            self.quiet.side_effect = b.InstallRejected()
            return result
        self.patch(m, 'finish', side_effect=finish)
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen()
        self.assertEqual(m.read_ready(self.pins)['state'], 'ready')  # Runtime ALSO checks shared install lock.

    def test_uncertain_final_unlock_durability_recreates_shared_runtime_lock(self):
        actual = os.fsync
        pin_info = self.pins.stat()
        failed = False
        def fsync(fd):
            nonlocal failed
            info = os.fstat(fd)
            if not failed and (info.st_dev, info.st_ino) == (pin_info.st_dev, pin_info.st_ino) and not (self.pins / b.INSTALL_LOCK).exists():
                failed = True
                raise OSError('synthetic final directory sync failure')
            return actual(fd)
        self.patch(c.os, 'fsync', side_effect=fsync)
        with self.assertRaises(b.InstallRejected): self.install()
        self.assertTrue(failed); self.frozen()
        self.assertEqual(c._app(self.app, joined=True), self.new_files)
        self.assertEqual(m.read_ready(self.pins)['generation'], '00000000000000000002')

    def test_symlink_hardlink_and_extra_artifact_files_denied(self):
        path = self.artifact / 'Contents/MacOS/TailgateReview'
        os.link(path, self.root / 'hardlink')
        with self.assertRaises(Exception): self.install()
        (self.root / 'hardlink').unlink()
        value = path.read_bytes(); path.unlink(); path.symlink_to(self.cert)
        with self.assertRaises(Exception): self.install()
        path.unlink(); path.write_bytes(value); path.chmod(0o700)
        (self.artifact / 'extra').write_bytes(b'EXTRA')
        with self.assertRaises(Exception): self.install()
        self.untouched(); self.native.assert_not_called()

    def test_noncanonical_duplicate_or_extra_approval_fields_denied(self):
        for data in (json.dumps(self.approval, indent=2).encode(),
                     b.canonical(self.approval).replace(b'{', b'{"format":1,', 1),
                     b.canonical(dict(self.approval, allow_writes=True))):
            Path(self.args.approval).write_bytes(data)
            with self.assertRaises(b.InstallRejected): self.install(approval_sha256=l.digest(data))
            self.untouched(); self.native.assert_not_called()

    def test_actual_native_verifier_rejects_unsigned_target_ui(self):
        self.native.side_effect = ACTUAL_NATIVE
        with self.assertRaises(b.rotation.RotationRejected): self.install()
        self.untouched(); self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_actual_native_verifier_rejects_unsigned_target_helper(self):
        self.native.side_effect = lambda path, **kw: (ACTUAL_NATIVE(path, **kw) if kw['identifier'] == l.HELPER_ID else True)
        with self.assertRaises(b.rotation.RotationRejected): self.install()
        self.untouched(); self.assertFalse((self.pins / b.INSTALL_LOCK).exists())

    def test_actual_native_verifier_rejects_unsigned_source_helper(self):
        self.native.side_effect = lambda path, **kw: (ACTUAL_NATIVE(path, **kw) if kw['cdhash'] == 'b' * 40 else True)
        with self.assertRaises(b.InstallRejected): self.install()
        self.frozen(); self.untouched()

    def test_cli_has_no_predecessor_namespace_destination_or_force_override(self):
        source = (ROOT / 'Scripts/correct-e4faa53-reader-session.py').read_text()
        for flag in ('--home', '--source-commit', '--namespace', '--force', '--allow-writes', '--identity', '--keychain'):
            self.assertNotIn("'" + flag + "'", source)
        self.assertNotIn('manifest.begin_rotation(', source)
        self.assertNotIn('rotation.rotate(', source)
        self.assertEqual(c.TARGET_NAMESPACE, 'dev.tailgate.local-review.authority.session.v2')
        self.assertEqual(c.SETUP_ACCOUNT, 'reader-setup-v1')


if __name__ == '__main__':
    unittest.main()
