"""Offline structural fixtures. Native trust is tested separately with a dummy signer.

Reuse only the historical fixture generator/command simulator, not its mode
expectations. Never open the operator Keychain, app, credentials or network.
"""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


p = load('reviewed_package', ROOT / 'Scripts/package-reviewed-local.py')
l = p.layout
fixtures = load('reviewed_fixture_helpers', Path(__file__).with_name('test_package_readonly_helper.py'))
# This private fixture module instance patches only this packager's primitives.
fixtures.p, fixtures.l = p.base, l
F = fixtures.ReadonlyPackageTests


class ReviewedPackageTests(unittest.TestCase):
    setUp = F.setUp
    make_archive = F.make_archive
    fake_native = F.fake_native
    fake_command = F.fake_command

    def stage_fixture(self):
        return p.stage(p.invocation(self.stage_args))

    def sign_fixture(self, staged=None):
        staged = staged or self.stage_fixture()
        return p.sign_or_verify(p.invocation([
            '--sign', '--artifact', str(self.stage), '--artifact-sha256', staged['artifact_sha256'],
            '--receipt-sha256', staged['receipt_sha256'], '--output', str(self.signed)] + self.signer_args))

    def verify_fixture(self, signed):
        return p.sign_or_verify(p.invocation([
            '--verify', '--artifact', str(self.signed), '--artifact-sha256', signed['artifact_sha256'],
            '--receipt-sha256', signed['receipt_sha256']] + self.signer_args))

    def test_live_capable_provenance_is_never_readonly_or_write_admission(self):
        staged = self.stage_fixture()
        signed = self.sign_fixture(staged)
        checked = self.verify_fixture(signed)
        self.assertEqual((staged['status'], signed['status'], checked['status']),
                         ('staged-reviewed-local', 'signed-reviewed-local', 'verified-reviewed-local'))
        for result in (staged, signed, checked):
            self.assertFalse(result['installed'])
            self.assertFalse(result['write_admission'])
        files, record = p.read_artifact(self.signed, signed['artifact_sha256'], signed['receipt_sha256'], True)
        self.assertEqual(record['format'], 2)
        self.assertEqual(record['capability_profile'], 'reviewed-live-capable-unadmitted')
        self.assertEqual(record['stage_sha256'], staged['artifact_sha256'])
        self.assertEqual(record['stage_receipt_sha256'], staged['receipt_sha256'])
        self.assertNotIn('helper_reused', record)
        for role, binary in p.base.BINARIES.items():
            self.assertEqual(record[role + '_sha256'], p.base.digest(files[binary]))
        with self.assertRaises(ValueError):
            p.base.read_artifact(self.signed, signed['artifact_sha256'], signed['receipt_sha256'], True)
        correction = load('reviewed_old_correction', ROOT / 'Scripts/correct-e4faa53-reader-session.py')
        with self.assertRaises(ValueError):
            correction._build(self.signed / 'receipt.json', signed['receipt_sha256'])

    def test_inner_then_outer_and_published_bundles_and_binaries_native_verified(self):
        signed = self.sign_fixture()
        self.verify_fixture(signed)
        signing = [c for c in self.calls if '--sign' in c]
        self.assertEqual([Path(c[-1]).name for c in signing], [l.HELPER_NAME, l.APP])
        for c in signing:
            self.assertNotIn('--deep', c)
            self.assertIn('--timestamp=none', c)
        for name in (l.APP, l.HELPER_NAME, 'TailgateReview', 'TailgateAuthority'):
            self.assertTrue(any('--verify' in c and c[-1].startswith(str(self.signed / 'package'))
                                and Path(c[-1]).name == name for c in self.calls))

    def test_no_legacy_receipt_admitted_even_with_independently_recomputed_pin(self):
        staged = self.stage_fixture()
        path = self.stage / 'receipt.json'
        record = json.loads(path.read_bytes())
        record.update(format=1, mode='staged-readonly-helper')
        del record['capability_profile']
        path.write_bytes(p.base.canonical(record))
        staged['receipt_sha256'] = p.base.digest(path.read_bytes())
        with self.assertRaises(ValueError): self.sign_fixture(staged)
        self.key_check.assert_not_called()

    def test_capability_format_and_extra_authority_claims_rejected(self):
        staged = self.stage_fixture()
        path = self.stage / 'receipt.json'
        original = path.read_bytes()
        for change in ({'format': True}, {'capability_profile': 'readonly'},
                       {'write_admission': True}, {'helper_reused': True}):
            with self.subTest(change=change):
                record = json.loads(original); record.update(change)
                path.write_bytes(p.base.canonical(record))
                bad = dict(staged, receipt_sha256=p.base.digest(path.read_bytes()))
                with self.assertRaises(ValueError): self.sign_fixture(bad)
        self.key_check.assert_not_called()

    def test_no_helper_reuse_signer_path_force_or_install_override(self):
        for option in ('--reuse-helper', '--keychain', '--force', '--install', '--allow-readonly'):
            with self.subTest(option=option), mock.patch('sys.stderr'):
                with self.assertRaises(SystemExit): p.invocation(self.stage_args + [option, '/untrusted'])
        self.assertFalse(self.calls)

    def test_archive_pin_precedes_build(self):
        self.stage_args[self.stage_args.index('--archive-sha256') + 1] = '0' * 64
        with self.assertRaises(ValueError): self.stage_fixture()
        self.assertFalse(self.calls)

    def test_archive_commit_and_frozen_manifest_enforced(self):
        for changes, commit in [({}, 'b' * 40), ({'Package.swift': b'// wrong manifest'}, None),
                                ({'Sources/Unknown/Bad.swift': b'bad'}, None)]:
            with self.subTest(changes=changes, commit=commit):
                self.make_archive(changes=changes, commit=commit)
                self.stage_args[self.stage_args.index('--archive-sha256') + 1] = p.base.digest(self.archive.read_bytes())
                with self.assertRaises(ValueError): self.stage_fixture()
        self.assertFalse(self.calls)

    test_signature_and_signing_side_effects_fail_closed = F.test_signature_and_signing_side_effects_fail_closed
    test_stage_payload_tamper_rejected_even_with_new_tree_pin = F.test_stage_payload_tamper_rejected_even_with_new_tree_pin
    test_external_receipt_and_layout_pins_both_required = F.test_external_receipt_and_layout_pins_both_required
    test_unexpected_receipt_or_package_file_rejected = F.test_unexpected_receipt_or_package_file_rejected
    test_certificate_pin_and_identity_must_match_independently = F.test_certificate_pin_and_identity_must_match_independently

    def test_signed_helper_tamper_even_with_recomputed_artifact_pin_is_rejected(self):
        signed = self.sign_fixture()
        (self.signed / 'package' / l.HELPER_BINARY).write_bytes(fixtures.macho(code=b'UNREVIEWED'))
        signed['artifact_sha256'] = l.tree_pin(p.base.read_package(self.signed / 'package', True))
        with self.assertRaises(ValueError): self.verify_fixture(signed)

    def test_no_overwrite_unsafe_output_or_nested_output(self):
        staged = self.stage_fixture()
        for output in (self.stage, self.stage / 'nested'):
            self.signed = output
            with self.assertRaises(ValueError): self.sign_fixture(staged)
        self.key_check.assert_not_called()
        p.read_artifact(self.stage, staged['artifact_sha256'], staged['receipt_sha256'], False)

    def test_root_sudo_and_mixed_modes_fail_before_io(self):
        for context in (mock.patch.object(p.os, 'getuid', return_value=0),
                        mock.patch.dict(p.os.environ, {'SUDO_USER': 'fixture'})):
            with context, self.assertRaises(ValueError): p.invocation(self.stage_args)
        with self.assertRaises(ValueError): p.invocation(self.stage_args + self.signer_args)
        self.assertFalse(self.calls)


def load_tests(loader, tests, pattern):
    # F is a fixture-method provider, not a second test suite to rediscover.
    return loader.loadTestsFromTestCase(ReviewedPackageTests)


if __name__ == '__main__':
    unittest.main()
