"""Offline fixtures only. No signing key, real Keychain, app, network or UI access.

Mach-O/signature fixtures are structural, NOT executable or native signatures.
These tests prove command construction and fail-closed boundaries, not macOS trust.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'Scripts/package-readonly-helper.py'
spec = importlib.util.spec_from_file_location('readonly_package', SCRIPT)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
l = p.layout


def macho(code=b'READONLY-CODE', signature=b'ADHOC---'):
    """Thin structural fixture with signature storage, never launched."""
    content = code.ljust(16, b'\0') + b'LINKDATA'
    commands = [struct.pack('<II16sQQQQIIII', 0x19, 152, b'__TEXT', 0x100000000,
                            4096, 0, 4112, 7, 5, 1, 0) +
                struct.pack('<16s16sQQIIIIIIII', b'__text', b'__TEXT', 0x100001000,
                            16, 4096, 2, 0, 0, 0, 0, 0, 0),
                struct.pack('<II16sQQQQIIII', 0x19, 72, b'__LINKEDIT', 0x100002000,
                            4096 + len(signature), 4112, 8 + len(signature), 7, 1, 0, 0),
                struct.pack('<IIII', 0x1d, 16, 4120, len(signature))]
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, len(commands),
                         sum(map(len, commands)), 0x200085, 0)
    return (header + b''.join(commands)).ljust(4096, b'\0') + content + signature


class ReadonlyPackageTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0:
            self.skipTest('ordinary caller required for protected fixture paths')
        self.temporary = tempfile.TemporaryDirectory(prefix='readonly-package-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.archive = self.root / 'source.tar'
        self.commit = 'a' * 40
        self.cert_bytes = b'\x30\x06PUBLIC'
        self.cert = self.root / 'public.der'
        p.write_file(self.cert, self.cert_bytes)
        self.identity = hashlib.sha1(self.cert_bytes).hexdigest()
        self.certpin = p.digest(self.cert_bytes)
        self.stage = self.root / 'stage'
        self.signed = self.root / 'signed'
        self.calls = []
        self.bad = None
        self.make_archive()
        self.stage_args = ['--stage', '--archive', str(self.archive), '--archive-sha256',
                           p.digest(self.archive.read_bytes()), '--commit', self.commit,
                           '--output', str(self.stage)]
        self.signer_args = ['--certificate', str(self.cert), '--certificate-sha256', self.certpin,
                            '--identity', self.identity]
        self.real_command = p.command
        self.real_keychain_check = p.signing_keychain
        self.commands = mock.patch.object(p, 'command', self.fake_command)
        self.commands.start(); self.addCleanup(self.commands.stop)
        self.native = mock.patch.object(p.rotation, '_command', self.fake_native)
        self.native.start(); self.addCleanup(self.native.stop)
        self.keys = mock.patch.object(p, 'signing_keychain', return_value=Path('/synthetic/Tailgate Signing.keychain-db'))
        self.key_check = self.keys.start(); self.addCleanup(self.keys.stop)

    def make_archive(self, changes=None, extra=None, commit=None):
        files = {'Package.swift': (ROOT / 'Package.swift').read_bytes(),
                 'Sources/TailgateReview/App.swift': b'// synthetic UI\n',
                 'Sources/TailgateAuthority/ServiceMain.swift': b'// synthetic helper\n',
                 'Scripts/never-run.sh': b'exit 99\n'}
        for target in p.TARGETS - {'TailgateReview', 'TailgateAuthority'}:
            files['Sources/' + target + '/Fixture.swift'] = b'// source\n'
        for target in p.TEST_TARGETS:
            files['Tests/' + target + '/Fixture.swift'] = b'// test\n'
        files.update(changes or {})
        with tarfile.open(self.archive, 'w', format=tarfile.PAX_FORMAT,
                          pax_headers={'comment': commit or self.commit}) as archive:
            for name, data in files.items():
                item = tarfile.TarInfo(name); item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            if extra:
                archive.addfile(extra)
        self.archive.chmod(0o600)

    def fake_native(self, args, work):
        _, out, err = self.fake_command(args, cwd=Path(work))
        return out, err

    def fake_command(self, args, *, cwd, **kwargs):
        args = [str(x) for x in args]
        self.calls.append(args)
        if args[0] == '/usr/bin/xcrun':
            return 0, b'15.2\n', b''
        if args[0] == '/usr/bin/swift':
            if '--version' in args:
                return 0, b'Apple Swift synthetic offline fixture\n', b''
            scratch = Path(args[args.index('--scratch-path') + 1])
            binary_dir = scratch / 'arm64-apple-macosx/release'
            if '--show-bin-path' in args:
                return 0, str(binary_dir).encode() + b'\n', b''
            self.assertFalse((Path(cwd) / 'Scripts').exists())
            self.assertTrue((Path(cwd) / 'Tests/TailgateLiveTests/Fixture.swift').exists())
            product = args[args.index('--product') + 1]
            binary_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            p.write_file(binary_dir / product, macho(code=b'UI' if product == 'TailgateReview' else b'HELPER'))
            (binary_dir / product).chmod(0o755)
            return 0, b'', b''
        if args[0] == '/usr/bin/openssl':
            return 0, b'Certificate:\n X509v3 Extended Key Usage: Code Signing\n', b''
        self.assertEqual(args[0], '/usr/bin/codesign')
        bundle = Path(args[-1])
        if bundle.name in ('TailgateReview', 'TailgateAuthority'):
            bundle = bundle.parent.parent.parent
        helper = bundle.name == l.HELPER_NAME
        identifier = l.HELPER_ID if helper else l.UI_ID
        codehash = ('c' if helper else 'b') * 40
        if '--sign' in args:
            self.assertIn('--keychain', args)
            self.assertNotIn('--deep', args)
            binary = bundle / 'Contents/MacOS' / ('TailgateAuthority' if helper else 'TailgateReview')
            code = b'HELPER' if helper else b'UI'
            if self.bad == 'payload' and not helper:
                code = b'UNREVIEWED'
            binary.write_bytes(macho(code=code, signature=b'CERT-SIGNATURE-FIXTURE'))
            seal = bundle / 'Contents/_CodeSignature'
            seal.mkdir(mode=0o700)
            p.write_file(seal / 'CodeResources', b'helper seal' if helper else b'ui seal')
            if self.bad == 'helper-mutation' and not helper:
                (bundle / 'Contents/XPCServices/TailgateAuthority.xpc/Contents/_CodeSignature/CodeResources').write_bytes(b'MUTATED')
            if self.bad == 'extra-file' and not helper:
                p.write_file(bundle / 'Contents/extra', b'UNEXPECTED')
            if self.bad == 'plist' and not helper:
                (bundle / 'Contents/Info.plist').write_bytes(b'wrong plist')
        elif '--verify' in args:
            if self.bad == 'strict-verification':
                raise p.Rejected()
        elif '--verbose=4' in args:
            signed = (bundle / 'Contents/_CodeSignature').exists()
            text = ('Identifier=' + identifier + '\nflags=' +
                    ('0x10000(runtime)\nTeamIdentifier=not set\nCDHash=' + codehash + '\n'
                     if signed else '0x2(adhoc)\n'))
            if self.bad == 'wrong-id' and signed:
                text = text.replace(identifier, 'wrong.id')
            if self.bad == 'no-runtime' and signed:
                text = text.replace('0x10000', '0x0')
            if self.bad == 'team' and signed:
                text = text.replace('not set', 'WRONGTEAM')
            return 0, b'', text.encode()
        elif '-r-' in args:
            dr = p.requirement(identifier, self.identity)
            if self.bad == 'wrong-dr':
                dr += ' or true'
            return 0, b'', ('designated => ' + dr + '\n').encode()
        elif '--entitlements' in args:
            return 0, b'ENTITLEMENTS' if self.bad == 'entitlements' else b'', b''
        elif any(x.startswith('--extract-certificates=') for x in args):
            prefix = next(x.split('=', 1)[1] for x in args if x.startswith('--extract-certificates='))
            p.write_file(Path(prefix + '0'), b'WRONG-CERT' if self.bad == 'wrong-cert' else self.cert_bytes)
            if self.bad == 'cert-chain':
                p.write_file(Path(prefix + '1'), b'UNEXPECTED-CHAIN')
        return 0, b'', b''

    def stage_fixture(self):
        result = p.stage(p.invocation(self.stage_args))
        return result

    def sign_fixture(self, stage_result=None, **extra):
        staged = stage_result or self.stage_fixture()
        argv = ['--sign', '--artifact', str(self.stage), '--artifact-sha256', staged['artifact_sha256'],
                '--receipt-sha256', staged['receipt_sha256'], '--output', str(self.signed)] + self.signer_args
        for key, value in extra.items():
            argv += ['--' + key.replace('_', '-'), str(value)]
        return p.sign_or_verify(p.invocation(argv))

    def verify_fixture(self, signed):
        return p.sign_or_verify(p.invocation([
            '--verify', '--artifact', str(self.signed), '--artifact-sha256', signed['artifact_sha256'],
            '--receipt-sha256', signed['receipt_sha256']] + self.signer_args))

    def test_builds_only_two_exact_products_with_no_script_execution(self):
        staged = self.stage_fixture()
        products = [c[c.index('--product') + 1] for c in self.calls if '--product' in c]
        self.assertEqual(products, ['TailgateReview', 'TailgateAuthority'])
        self.assertTrue(all('--disable-automatic-resolution' in c for c in self.calls if '--scratch-path' in c))
        self.assertTrue(all('-gnone' in c and '-file-prefix-map' in c
                            for c in self.calls if '--product' in c))
        files, record = p.read_artifact(self.stage, staged['artifact_sha256'], staged['receipt_sha256'], False)
        self.assertEqual(set(files), set(p.BINARIES.values()) | set(p.PLISTS))
        self.assertEqual(record['package_manifest_sha256'], p.PACKAGE_SHA256)
        self.assertEqual(p.PACKAGE_SHA256, p.digest((ROOT / 'Package.swift').read_bytes()))
        self.key_check.assert_not_called()

    def test_signs_inner_then_outer_and_verifies_published_closed_layout(self):
        signed = self.sign_fixture()
        self.assertEqual(self.verify_fixture(signed)['status'], 'verified-readonly-helper')
        signing = [c for c in self.calls if '--sign' in c]
        self.assertEqual([c[-1].split('/')[-1] for c in signing], [l.HELPER_NAME, l.APP])
        for c, identifier in zip(signing, (l.HELPER_ID, l.UI_ID)):
            self.assertEqual(c[c.index('--identifier') + 1], identifier)
            self.assertIn('--timestamp=none', c)
            self.assertIn('--digest-algorithm=sha256', c)
            self.assertEqual(c[c.index('--requirements') + 1], '=designated => ' + p.requirement(identifier, self.identity))
        files, record = p.read_artifact(self.signed, signed['artifact_sha256'], signed['receipt_sha256'], True)
        self.assertEqual(record['helper_sha256'], p.digest(files[l.HELPER_BINARY]))
        self.assertEqual(record['helper_tree_sha256'], l.tree_pin(l._helper_subset(files)))
        self.assertNotEqual(record['helper_sha256'], record['helper_tree_sha256'])
        self.assertEqual(record['ui_cdhash'], 'b' * 40)
        self.assertEqual(record['helper_cdhash'], 'c' * 40)
        published = str(self.signed / 'package')
        self.assertTrue(any('--verify' in c and c[-1].startswith(published) for c in self.calls))
        for executable in ('TailgateReview', 'TailgateAuthority'):
            self.assertTrue(any('--verify' in c and c[-1].startswith(published)
                                and c[-1].endswith('/MacOS/' + executable) for c in self.calls))

    def test_identical_inputs_have_stable_artifact_and_receipt_pins(self):
        first = self.stage_fixture()
        self.stage = self.root / 'stage-second'
        self.stage_args[-1] = str(self.stage)
        self.assertEqual(first, self.stage_fixture())

    def test_signed_helper_reuse_is_byte_identical_and_not_signed(self):
        first = self.sign_fixture()
        original = self.signed
        record = json.loads((original / 'receipt.json').read_bytes())
        helper = original / 'package' / l.HELPER_ROOT
        before = l._helper_files(helper)
        self.signed = self.root / 'reuse-signed'
        self.calls.clear()
        staged = {'artifact_sha256': record['stage_sha256'], 'receipt_sha256': record['stage_receipt_sha256']}
        result = self.sign_fixture(staged, reuse_helper=helper,
                                   helper_tree_sha256=record['helper_tree_sha256'], helper_cdhash=record['helper_cdhash'])
        self.assertEqual(l._helper_subset(l.read_layout(self.signed / 'package', ui_signed=True)), before)
        self.assertEqual(l._helper_files(helper), before)
        self.assertEqual(len([c for c in self.calls if '--sign' in c]), 1)
        self.assertEqual(self.verify_fixture(result)['status'], 'verified-readonly-helper')

    def test_helper_reuse_rejects_wrong_independent_tree_and_cdhash_pins(self):
        first = self.sign_fixture()
        original = self.signed
        record = json.loads((original / 'receipt.json').read_bytes())
        staged = {'artifact_sha256': record['stage_sha256'], 'receipt_sha256': record['stage_receipt_sha256']}
        for bad in ('helper_tree_sha256', 'helper_cdhash'):
            with self.subTest(bad=bad):
                self.signed = self.root / ('reuse-bad-' + bad)
                kwargs = dict(reuse_helper=original / 'package' / l.HELPER_ROOT,
                              helper_tree_sha256=record['helper_tree_sha256'], helper_cdhash=record['helper_cdhash'])
                kwargs[bad] = '0' * (40 if bad.endswith('cdhash') else 64)
                self.calls.clear()
                with self.assertRaises(ValueError): self.sign_fixture(staged, **kwargs)
                self.assertFalse(any('--sign' in c for c in self.calls))

    def test_wrong_archive_pin_fails_before_build(self):
        self.stage_args[self.stage_args.index('--archive-sha256') + 1] = '0' * 64
        with self.assertRaises(ValueError): self.stage_fixture()
        self.assertFalse(self.calls)

    def test_wrong_commit_manifest_and_unexpected_source_rejected(self):
        for changes, commit in [({}, 'b' * 40), ({'Package.swift': b'// unreviewed'}, None),
                                ({'Sources/Unknown/Bad.swift': b'bad'}, None),
                                ({'Sources/TailgateLive/unreviewed.json': b'bad'}, None)]:
            with self.subTest(changes=changes, commit=commit):
                self.make_archive(changes=changes, commit=commit)
                with self.assertRaises(ValueError):
                    p.archive_sources(self.archive.read_bytes(), self.commit)

    def test_links_traversal_duplicate_and_special_files_rejected(self):
        for kind, name in [(tarfile.SYMTYPE, 'link'), (tarfile.LNKTYPE, 'hardlink'),
                           (tarfile.FIFOTYPE, 'fifo'), (tarfile.REGTYPE, '../escape'),
                           (tarfile.REGTYPE, 'Package.swift')]:
            with self.subTest(kind=kind, name=name):
                item = tarfile.TarInfo(name); item.type = kind; item.linkname = '/secret'
                self.make_archive(extra=item)
                with self.assertRaises(ValueError): p.archive_sources(self.archive.read_bytes(), self.commit)

    def test_signature_and_signing_side_effects_fail_closed(self):
        staged = self.stage_fixture()
        for bad in ('payload', 'helper-mutation', 'extra-file', 'plist', 'wrong-id', 'no-runtime',
                    'team', 'wrong-dr', 'entitlements', 'wrong-cert', 'cert-chain', 'strict-verification'):
            with self.subTest(bad=bad):
                self.bad = bad
                self.signed = self.root / ('signed-' + bad)
                with self.assertRaises(ValueError): self.sign_fixture(staged)
                self.assertFalse(self.signed.exists())

    def test_stage_payload_tamper_rejected_even_with_new_tree_pin(self):
        result = self.stage_fixture()
        binary = self.stage / 'package' / l.HELPER_BINARY
        binary.write_bytes(macho(code=b'UNREVIEWED'))
        files = p.read_package(self.stage / 'package', False)
        result['artifact_sha256'] = l.tree_pin(files)
        with self.assertRaises(ValueError): self.sign_fixture(result)
        self.key_check.assert_not_called()

    def test_external_receipt_and_layout_pins_both_required(self):
        staged = self.stage_fixture()
        for field in ('artifact_sha256', 'receipt_sha256'):
            with self.subTest(field=field):
                bad = dict(staged); bad[field] = '0' * 64
                with self.assertRaises(ValueError): self.sign_fixture(bad)
        self.key_check.assert_not_called()

    def test_unexpected_receipt_or_package_file_rejected(self):
        staged = self.stage_fixture()
        for path in (self.stage / 'unexpected', self.stage / 'package' / 'unexpected'):
            p.write_file(path, b'unexpected')
            with self.assertRaises(ValueError): self.sign_fixture(staged)
            path.unlink()

    def test_output_may_not_mutate_pinned_input_artifact(self):
        staged = self.stage_fixture()
        self.signed = self.stage / 'nested-output'
        with self.assertRaises(ValueError): self.sign_fixture(staged)
        p.read_artifact(self.stage, staged['artifact_sha256'], staged['receipt_sha256'], False)
        self.key_check.assert_not_called()

    def test_existing_output_never_overwritten(self):
        self.stage.mkdir(mode=0o700)
        with self.assertRaises(ValueError): p.invocation(self.stage_args)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_unsafe_output_and_symlink_archive_rejected(self):
        unsafe = self.root / 'unsafe'; unsafe.mkdir(mode=0o777); unsafe.chmod(0o777)
        args = list(self.stage_args); args[-1] = str(unsafe / 'stage')
        with self.assertRaises(ValueError): p.invocation(args)
        self.archive.rename(self.root / 'source-real.tar')
        self.archive.symlink_to(self.root / 'source-real.tar')
        with self.assertRaises(OSError): self.stage_fixture()
        self.key_check.assert_not_called()

    def test_certificate_pin_and_identity_must_match_independently(self):
        staged = self.stage_fixture()
        for arg in ('--certificate-sha256', '--identity'):
            with self.subTest(arg=arg):
                before = list(self.signer_args)
                self.signer_args[self.signer_args.index(arg) + 1] = '0' * (40 if arg == '--identity' else 64)
                with self.assertRaises(ValueError): self.sign_fixture(staged)
                self.signer_args = before
        self.key_check.assert_not_called()

    def test_fixed_keychain_metadata_check_does_not_read_database_bytes(self):
        # Use a synthetic home/path only. Never point this test at the real DB.
        home = self.root / 'home'
        db = home / 'Library/Keychains/Tailgate Signing.keychain-db'
        db.parent.mkdir(mode=0o700, parents=True)
        p.write_file(db, b'NOT-A-KEYCHAIN')
        db.chmod(0o644)
        with mock.patch.object(p.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_dir=str(home))), \
                mock.patch.object(p.os, 'read', side_effect=AssertionError('must not read DB')):
            self.assertEqual(self.real_keychain_check(), db)
            db.unlink(); db.symlink_to(self.cert)
            with self.assertRaises(OSError): self.real_keychain_check()

    def test_minimal_subprocess_environment(self):
        # Call the unpatched wrapper, with process execution mocked instead.
        actual = self.real_command
        with mock.patch.dict(os.environ, {'HOME': '/wrong-home', 'DYLD_INSERT_LIBRARIES': 'bad',
                                           'HTTPS_PROXY': 'bad', 'SWIFT_EXEC': 'bad'}), \
                mock.patch.object(p.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_dir='/synthetic-home')), \
                mock.patch.object(p.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as run:
            for command, home in [(['/usr/bin/swift', '--version'], str(self.root)),
                                  (['/usr/bin/codesign', '--verify', 'bundle'], str(self.root)),
                                  (['/usr/bin/codesign', '--force', '--sign', self.identity], '/synthetic-home')]:
                actual(command, cwd=self.root)
                env = run.call_args.kwargs['env']
                self.assertEqual(env['HOME'], home)
                self.assertEqual(env['DEVELOPER_DIR'], '/Library/Developer/CommandLineTools')
                self.assertNotIn('DYLD_INSERT_LIBRARIES', env)
                self.assertNotIn('HTTPS_PROXY', env)
                self.assertNotIn('SWIFT_EXEC', env)

    def test_reuse_is_all_or_nothing_and_requires_independent_pins(self):
        staged = self.stage_fixture()
        with self.assertRaises(ValueError): self.sign_fixture(staged, reuse_helper='/not/a/helper')
        self.key_check.assert_not_called()

    def test_root_sudo_and_mixed_modes_rejected_before_io(self):
        for context in (mock.patch.object(p.os, 'getuid', return_value=0),
                        mock.patch.dict(os.environ, {'SUDO_USER': 'fixture'})):
            with context, self.assertRaises(ValueError): p.invocation(self.stage_args)
        with self.assertRaises(ValueError): p.invocation(self.stage_args + self.signer_args)
        self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main()
