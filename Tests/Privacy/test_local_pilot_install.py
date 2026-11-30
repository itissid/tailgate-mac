"""Synthetic/offline installer checks. Never install real code, sign or use keys."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_local_review_package import macho

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'Scripts/install-local-pilot.py'
spec = importlib.util.spec_from_file_location('local_pilot_installer', SCRIPT)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
package = installer.package


class LocalPilotInstallTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0:
            self.skipTest('Filesystem fixtures require an ordinary account')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.account = self.root / 'synthetic-home'
        self.account.mkdir(mode=0o700)
        self.cert_bytes = b'\x30\x06PUBLIC'
        self.cert = self.root / 'public.der'
        package.write_file(self.cert, self.cert_bytes)
        self.args = SimpleNamespace(artifact=str(self.root / 'signed'),
                                    artifact_sha256='', certificate=str(self.cert),
                                    certificate_sha256=package.digest(self.cert_bytes), quiescent=True)
        self.identity = hashlib.sha1(self.cert_bytes).hexdigest()
        self.calls = []
        self.ps = b'/sbin/launchd\n/usr/bin/python3\n'
        self.entitlements = b''
        self.signature_identifier = package.IDENTIFIER
        self.signature_flags = '0x10000(runtime)'
        self.extracted_cert = self.cert_bytes
        self.extra_chain = False
        self.executable_hash_mismatch = False
        self.make_artifact()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(installer, 'home', return_value=self.account).start()
        mock.patch.object(package, 'command', side_effect=self.command).start()
        mock.patch.object(installer, 'rename_exclusive', side_effect=self.rename).start()

    @property
    def app(self):
        return self.account / 'Applications' / installer.APP_NAME

    @property
    def pin_parent(self):
        return self.account / 'Library/Application Support/TailgateLocal'

    @property
    def pin(self):
        return self.pin_parent / installer.PIN_NAME

    def make_artifact(self, code=b'ORIGINAL-REVIEW', path=None):
        root = Path(path or self.args.artifact)
        root.mkdir(mode=0o700)
        binary = macho(code=code, signature=b'CERTIFICATE-SIGNATURE-FIXTURE')
        record = {'format': 1, 'mode': 'signed-local-review', 'bundle_id': package.IDENTIFIER,
                  'live_enabled': False, 'archive_sha256': 'a' * 64, 'commit': 'b' * 40,
                  'package_manifest_sha256': package.PACKAGE_SHA256, 'toolchain': 'offline fixture',
                  'unsigned_executable_sha256': package.digest(macho(code=code)),
                  'payload_sha256': package.macho_payload(binary),
                  'certificate_sha256': self.args.certificate_sha256, 'identity': self.identity,
                  'designated_requirement': package.requirement(self.identity), 'stage_sha256': 'c' * 64,
                  'signed_executable_sha256': package.digest(binary)}
        files = {package.BINARY: binary, package.PLIST: plistlib.dumps(package.INFO),
                 package.MANIFEST: package.canonical(record),
                 package.APP + '/Contents/_CodeSignature/CodeResources': b'synthetic resource seal'}
        for name, data in files.items():
            package.write_file(root / name, data, executable=name == package.BINARY)
        self.args.artifact = str(root)
        self.args.artifact_sha256 = package.tree_pin(files)
        return files

    def cdhash(self, app):
        # Not a real CodeDirectory! Tool output is mocked; arbitrary synthetic
        # package data must never be executed to exercise deployment transitions.
        target = Path(app)
        executable = target if target.is_file() else target / 'Contents/MacOS/TailgateReview'
        value = hashlib.sha1(executable.read_bytes()).hexdigest()
        return '0' * 40 if target.is_file() and self.executable_hash_mismatch else value

    def command(self, args, *, cwd, **kwargs):
        args = list(map(str, args))
        self.calls.append(args)
        if args[0] == '/bin/ps':
            return 0, self.ps, b''
        if args[0] == '/usr/bin/openssl':
            return 0, b'Certificate:\n X509v3 Extended Key Usage: Code Signing\n', b''
        self.assertEqual(args[0], '/usr/bin/codesign')
        self.assertNotIn('--sign', args)
        self.assertNotIn('--keychain', args)
        if '--verbose=4' in args:
            text = ('Identifier=' + self.signature_identifier + '\nCodeDirectory v=20500 size=1 flags=' +
                    self.signature_flags + ' hashes=1+0 location=embedded\nTeamIdentifier=not set\nCDHash=' +
                    self.cdhash(args[-1]) + '\n')
            return 0, b'', text.encode()
        if '-r-' in args:
            return 0, b'', ('designated => ' + package.requirement(self.identity) + '\n').encode()
        if '--extract-certificates' in args:
            prefix = args[args.index('--extract-certificates') + 1]
            package.write_file(Path(prefix + '0'), self.extracted_cert)
            if self.extra_chain:
                package.write_file(Path(prefix + '1'), b'extra public certificate')
        if '--entitlements' in args:
            return 0, self.entitlements, b''
        return 0, b'', b''

    def rename(self, source_fd, source, target_fd, target):
        # Portable synthetic equivalent of Darwin RENAME_EXCL. Real production
        # renameatx_np is separately checked below on Darwin with fixture paths.
        self.assertFalse(installer.exists(target_fd, target))
        os.rename(source, target, src_dir_fd=source_fd, dst_dir_fd=target_fd)

    def run_install(self):
        return installer.install(self.args)

    def update_artifact(self):
        return self.make_artifact(code=b'UPDATED-REVIEW', path=self.root / 'signed-update')

    def assert_no_deployment(self):
        self.assertFalse((self.account / 'Applications').exists())
        self.assertFalse((self.account / 'Library').exists())

    def test_operator_cli_is_explicit_and_no_privileged_or_implicit_defaults(self):
        args = ['--artifact', self.args.artifact, '--artifact-sha256', self.args.artifact_sha256,
                '--certificate', str(self.cert), '--certificate-sha256', self.args.certificate_sha256,
                '--quiescent']
        with mock.patch.object(package, 'ordinary_caller') as caller, \
                mock.patch.object(installer.sys, 'platform', 'darwin'), \
                mock.patch.object(installer.os, 'stat', return_value=SimpleNamespace(st_uid=os.getuid())):
            self.assertTrue(installer.invocation(args).quiescent)
            caller.assert_called_once()
            with mock.patch('sys.stderr'), self.assertRaises(SystemExit):
                installer.invocation(args[:-1])
            for extra in ('--identity', '--keychain', '--home', '--rollback', '--launch'):
                with mock.patch('sys.stderr'), self.assertRaises(SystemExit):
                    installer.invocation(args + [extra, '/not/read'])
        for uid, euid, gid, egid in ((0, 0, 1, 1), (501, 0, 1, 1), (501, 501, 1, 0)):
            with mock.patch.object(package.os, 'getuid', return_value=uid), \
                    mock.patch.object(package.os, 'geteuid', return_value=euid), \
                    mock.patch.object(package.os, 'getgid', return_value=gid), \
                    mock.patch.object(package.os, 'getegid', return_value=egid), \
                    mock.patch.object(package, 'read_file', side_effect=AssertionError('read')):
                with self.assertRaises(package.Rejected):
                    installer.invocation(args)

    def test_initial_install_uses_fixed_paths_and_private_independent_pin(self):
        with mock.patch.dict(os.environ, {'HOME': '/not/the/account/home'}):
            result = self.run_install()
        self.assertEqual(result['status'], 'installed-local-pilot')
        self.assertTrue(self.app.is_dir())
        self.assertEqual(stat.S_IMODE(self.pin_parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.pin.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.pin.read_bytes()), {'version': 1,
                         'certificate_sha256': self.args.certificate_sha256, 'cdhash': self.cdhash(self.app)})
        self.assertEqual(set(p.name for p in self.pin_parent.iterdir()), {installer.PIN_NAME})
        self.assertFalse(any(c[0] in ('/usr/bin/security', '/usr/bin/swift', '/usr/bin/open') for c in self.calls))
        self.assertTrue(all('--sign' not in c and '--keychain' not in c for c in self.calls))

    def test_permissive_operator_umask_cannot_make_generated_app_or_pin_public(self):
        previous = os.umask(0o022)
        try:
            self.assertEqual(self.run_install()['status'], 'installed-local-pilot')
            self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(self.pin.stat().st_mode), 0o600)
            current = os.umask(0o022)
            self.assertEqual(current, 0o022)
        finally:
            os.umask(previous)

    def test_wrong_external_artifact_pin_rejected_before_tools_or_destinations(self):
        self.args.artifact_sha256 = '0' * 64
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assertEqual(self.calls, [])
        self.assert_no_deployment()

    def test_wrong_public_pin_not_derived_from_signature(self):
        self.args.certificate_sha256 = '0' * 64
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assertEqual(self.calls, [])
        self.assert_no_deployment()

    def test_mismatched_embedded_public_leaf_is_rejected(self):
        self.extracted_cert = b'not the operator approved certificate'
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assert_no_deployment()

    def test_extra_chain_or_different_executable_code_hash_is_rejected(self):
        self.extra_chain = True
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.extra_chain = False
        self.executable_hash_mismatch = True
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assert_no_deployment()

    def test_signature_id_hardened_and_nonadhoc_are_required(self):
        for identifier, flags in (('dev.tailgate.mac', '0x10000(runtime)'),
                                  (package.IDENTIFIER, '0x0(none)'),
                                  (package.IDENTIFIER, '0x10002(adhoc,runtime)')):
            with self.subTest(identifier=identifier, flags=flags):
                self.signature_identifier, self.signature_flags = identifier, flags
                with self.assertRaises(package.Rejected):
                    self.run_install()
                self.assert_no_deployment()

    def test_any_entitlement_blob_even_empty_plist_is_rejected(self):
        for value in ({}, {'com.apple.security.get-task-allow': True}):
            self.entitlements = plistlib.dumps(value)
            with self.assertRaises(package.Rejected):
                self.run_install()
            self.assert_no_deployment()

    def test_profile_extra_file_symlink_hardlink_and_traversal_are_rejected(self):
        app = Path(self.args.artifact) / package.APP
        extra = app / 'Contents/embedded.provisionprofile'
        package.write_file(extra, b'profile')
        with self.assertRaises(package.Rejected):
            self.run_install()
        extra.unlink()
        target = Path(self.args.artifact) / package.PLIST
        data = target.read_bytes()
        target.unlink()
        target.symlink_to(self.cert)
        with self.assertRaises(package.Rejected):
            self.run_install()
        target.unlink()
        package.write_file(target, data)
        os.link(target, self.root / 'extra-hardlink')
        with self.assertRaises(package.Rejected):
            self.run_install()
        (self.root / 'extra-hardlink').unlink()
        self.args.artifact += '/../signed'
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assert_no_deployment()

    def test_running_app_is_refused_before_deployment(self):
        self.ps += b'/Applications/Other Copy.app/Contents/MacOS/TailgateReview\n'
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assert_no_deployment()

    def test_update_preserves_prior_app_pin_and_unrelated_state(self):
        self.run_install()
        old_binary = (self.app / 'Contents/MacOS/TailgateReview').read_bytes()
        old_pin = self.pin.read_bytes()
        sentinel = self.pin_parent / 'journal-and-oauth-do-not-touch'
        package.write_file(sentinel, b'untouched local state')
        self.update_artifact()
        result = self.run_install()
        recovery = Path(result['recovery_directory'])
        self.assertEqual((recovery / 'previous.app/Contents/MacOS/TailgateReview').read_bytes(), old_binary)
        self.assertEqual((recovery / 'previous-pin.json').read_bytes(), old_pin)
        self.assertNotEqual((self.app / 'Contents/MacOS/TailgateReview').read_bytes(), old_binary)
        self.assertNotEqual(self.pin.read_bytes(), old_pin)
        self.assertEqual(sentinel.read_bytes(), b'untouched local state')

    def test_update_requires_old_approved_signer_and_cdhash(self):
        self.run_install()
        original = self.pin.read_bytes()
        old_binary = (self.app / 'Contents/MacOS/TailgateReview').read_bytes()
        self.update_artifact()
        for field, bad in (('certificate_sha256', '0' * 64), ('cdhash', '0' * 40)):
            changed = json.loads(original)
            changed[field] = bad
            self.pin.write_bytes(package.canonical(changed))
            with self.assertRaises(installer.InstallationFailed):
                self.run_install()
            self.assertEqual((self.app / 'Contents/MacOS/TailgateReview').read_bytes(), old_binary)
        self.pin.write_bytes(original)

    def test_update_rejects_old_identity_and_profile_without_adopting_them(self):
        self.run_install()
        self.update_artifact()
        plist = self.app / 'Contents/Info.plist'
        original = plist.read_bytes()
        altered = plistlib.loads(original)
        altered['CFBundleIdentifier'] = 'dev.somebody.else'
        plist.write_bytes(plistlib.dumps(altered))
        with self.assertRaises(installer.InstallationFailed):
            self.run_install()
        plist.write_bytes(original)
        package.write_file(self.app / 'Contents/embedded.mobileprovision', b'unexpected')
        with self.assertRaises(installer.InstallationFailed):
            self.run_install()
        self.assertTrue((self.app / 'Contents/embedded.mobileprovision').exists())

    def test_each_publication_failure_keeps_old_app_and_pin_recoverable(self):
        # Each separate sandbox begins with a valid install; inject failure at
        # old-app retirement, old-pin retirement, new-app publication, new-pin publication.
        for fail_at in range(1, 5):
            with self.subTest(rename=fail_at):
                self.account = self.root / ('failure-home-%d' % fail_at)
                self.account.mkdir(mode=0o700)
                # home patch follows this mutable test fixture, never the real home.
                with mock.patch.object(installer, 'home', side_effect=lambda: self.account):
                    self.run_install()
                    old_binary = (self.app / 'Contents/MacOS/TailgateReview').read_bytes()
                    old_pin = self.pin.read_bytes()
                    self.make_artifact(code=('FAILURE-UPDATE-%d' % fail_at).encode(),
                                       path=self.root / ('failure-update-%d' % fail_at))
                    count = [0]
                    def failing(*args):
                        count[0] += 1
                        if count[0] == fail_at:
                            raise OSError('synthetic installer failure')
                        self.rename(*args)
                    with mock.patch.object(installer, 'rename_exclusive', side_effect=failing):
                        with self.assertRaises(installer.InstallationFailed) as error:
                            self.run_install()
                    recovery = Path(error.exception.recovery)
                    previous_app = recovery / 'previous.app'
                    previous_pin = recovery / 'previous-pin.json'
                    self.assertEqual(((previous_app if previous_app.exists() else self.app) /
                                      'Contents/MacOS/TailgateReview').read_bytes(), old_binary)
                    self.assertEqual((previous_pin if previous_pin.exists() else self.pin).read_bytes(), old_pin)
                    self.assertFalse((self.pin_parent / '.install-lock').exists())

    def test_failure_after_publication_preserves_old_material_without_rollback(self):
        self.run_install()
        old_binary = (self.app / 'Contents/MacOS/TailgateReview').read_bytes()
        old_pin = self.pin.read_bytes()
        self.update_artifact()
        real_signature = installer.signature
        def fail_final(app, *args):
            if Path(app) == self.app and (self.app / 'Contents/MacOS/TailgateReview').read_bytes() != old_binary:
                raise OSError('synthetic final verification failure')
            return real_signature(app, *args)
        with mock.patch.object(installer, 'signature', side_effect=fail_final):
            with self.assertRaises(installer.InstallationFailed) as error:
                self.run_install()
        recovery = Path(error.exception.recovery)
        self.assertEqual((recovery / 'previous.app/Contents/MacOS/TailgateReview').read_bytes(), old_binary)
        self.assertEqual((recovery / 'previous-pin.json').read_bytes(), old_pin)
        self.assertNotEqual((self.app / 'Contents/MacOS/TailgateReview').read_bytes(), old_binary)
        self.assertEqual(json.loads(self.pin.read_bytes())['cdhash'], self.cdhash(self.app))

    def test_new_launch_after_retirement_stops_and_retains_recovery(self):
        self.run_install()
        self.update_artifact()
        old_pin = self.pin.read_bytes()
        checks = [0]
        real_quiescent = installer.quiescent
        def launch(work):
            checks[0] += 1
            if checks[0] == 3:
                self.ps += b'TailgateReview\n'
            return real_quiescent(work)
        with mock.patch.object(installer, 'quiescent', side_effect=launch):
            with self.assertRaises(installer.InstallationFailed) as error:
                self.run_install()
        recovery = Path(error.exception.recovery)
        self.assertTrue((recovery / 'previous.app').is_dir())
        self.assertEqual((recovery / 'previous-pin.json').read_bytes(), old_pin)
        self.assertFalse(self.app.exists())
        self.assertFalse(self.pin.exists())

    def test_existing_unpinned_or_missing_app_is_not_adopted(self):
        self.run_install()
        self.pin.rename(self.pin_parent / 'keep-pin')
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assertTrue(self.app.is_dir())
        (self.pin_parent / 'keep-pin').rename(self.pin)
        self.app.rename(self.app.parent / 'keep-app')
        with self.assertRaises(package.Rejected):
            self.run_install()
        self.assertTrue(self.pin.exists())

    def test_linked_destination_and_preexisting_lock_are_never_deleted(self):
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir(mode=0o700)
        (self.account / 'Applications').symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(OSError):
            self.run_install()
        self.assertTrue((self.account / 'Applications').is_symlink())
        self.assertEqual(list(elsewhere.iterdir()), [])
        (self.account / 'Applications').unlink()
        self.run_install()
        lock = self.pin_parent / '.install-lock'
        lock.mkdir(mode=0o700)
        package.write_file(lock / 'existing-owner', b'leave alone')
        with self.assertRaises(FileExistsError):
            self.run_install()
        self.assertEqual((lock / 'existing-owner').read_bytes(), b'leave alone')

    def test_pin_parent_and_pin_must_be_exactly_private(self):
        self.run_install()
        for mode in (0o755, 0o750):
            self.pin_parent.chmod(mode)
            with self.assertRaises(package.Rejected):
                self.run_install()
        self.pin_parent.chmod(0o700)
        self.pin.chmod(0o644)
        with self.assertRaises(installer.InstallationFailed):
            self.run_install()
        self.assertTrue(self.pin.exists())

    def test_pin_no_follow_single_link_and_stable_metadata(self):
        self.run_install()
        original = self.pin.read_bytes()
        self.pin.unlink()
        self.pin.symlink_to(self.cert)
        with self.assertRaises(installer.InstallationFailed):
            self.run_install()
        self.pin.unlink()
        package.write_file(self.pin, original)
        os.link(self.pin, self.pin_parent / 'retain-linked-pin')
        with self.assertRaises(installer.InstallationFailed):
            self.run_install()
        (self.pin_parent / 'retain-linked-pin').unlink()
        parent = installer.open_directory(self.pin_parent)
        try:
            native_fstat = os.fstat
            count = [0]
            def access_time_change(fd):
                info = native_fstat(fd)
                count[0] += 1
                if count[0] == 2:
                    values = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                    values['st_atime'] += 10
                    values['st_atime_ns'] += 10_000_000_000
                    return SimpleNamespace(**values)
                return info
            with mock.patch.object(installer.os, 'fstat', side_effect=access_time_change):
                self.assertEqual(installer.read_pin(parent)[1], original)
        finally:
            os.close(parent)

    def test_duplicate_or_boolean_pin_schema_rejected(self):
        self.run_install()
        for data in (b'{"version":1,"version":1,"certificate_sha256":"' + b'a' * 64 +
                     b'","cdhash":"' + b'b' * 40 + b'"}',
                     package.canonical({'version': True, 'certificate_sha256': 'a' * 64, 'cdhash': 'b' * 40})):
            self.pin.write_bytes(data)
            with self.assertRaises(installer.InstallationFailed):
                self.run_install()

    def test_darwin_extract_prefix_reaches_subprocess_as_attached_option(self):
        # Test the actual command wrapper, not the signing mock's internal API.
        # stop only this mock temporarily; all subprocess I/O remains synthetic.
        original = installer.load_package().command
        with mock.patch.object(package.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
            original(['/usr/bin/codesign', '--display', '--extract-certificates', self.root / 'leaf-',
                      self.root / 'never-executed.app'], cwd=self.root)
        argv = run.call_args[0][0]
        self.assertIn('--extract-certificates=' + str(self.root / 'leaf-'), argv)
        self.assertNotIn('--extract-certificates', argv)

    @unittest.skipUnless(os.uname().sysname == 'Darwin', 'Darwin exclusive rename primitive')
    def test_native_exclusive_rename_never_replaces_existing_file(self):
        # Test only ordinary fixture files, not an app installation.
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        package.write_file(self.root / 'first', b'first')
        package.write_file(self.root / 'second', b'second')
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError):
                fresh.rename_exclusive(fd, 'first', fd, 'second')
            fresh.rename_exclusive(fd, 'first', fd, 'third')
        finally:
            os.close(fd)
        self.assertEqual((self.root / 'second').read_bytes(), b'second')
        self.assertEqual((self.root / 'third').read_bytes(), b'first')


if __name__ == '__main__':
    unittest.main()
