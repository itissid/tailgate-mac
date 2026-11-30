"""Offline local identity tests: synthetic pins/apps; Security tooling is mocked.
Never signs, starts an app, opens Keychain, reads credentials, or contacts a tailnet.
"""
import contextlib
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('local_install_tests', ROOT / 'Scripts/local_install.py')
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)
CERTIFICATE = b'synthetic public leaf only; not a real certificate'
PIN = {'version': 1, 'certificate_sha256': hashlib.sha256(CERTIFICATE).hexdigest(), 'cdhash': 'a' * 40}


class PinTests(unittest.TestCase):
    def test_exact_schema_and_hex_case(self):
        self.assertEqual(local.parse_pin(json.dumps(PIN).encode()), PIN)
        self.assertEqual(local.parse_pin(json.dumps(dict(PIN, cdhash='A' * 40)).encode()), PIN)

    def test_reject_duplicates_extras_bad_version_and_bad_hex(self):
        values = [dict(PIN, extra=1), dict(PIN, version=True), dict(PIN, version=1.0),
                  dict(PIN, version=2), dict(PIN, certificate_sha256='f' * 63),
                  dict(PIN, cdhash='g' * 40), dict(PIN, cdhash=7), {}, [], None]
        raw = [json.dumps(value).encode() for value in values]
        raw += [b'', b'x' * 1025, b'{', b'\xff',
                json.dumps(PIN).replace('"version": 1', '"version": 1, "version": 1').encode()]
        for data in raw:
            with self.subTest(data=data[:80]), self.assertRaises((ValueError, TypeError, UnicodeError)):
                local.parse_pin(data)


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='tailgate-local-test-')
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        self.pin = self.home / local.PIN_RELATIVE
        self.pin.parent.mkdir(parents=True, mode=0o700)
        self.pin.write_text(json.dumps(PIN))
        self.home_mock = mock.patch.object(local, 'home', return_value=self.home)
        self.home_mock.start()
        self.addCleanup(self.home_mock.stop)
        # The implementation is macOS-only. On other hosts use the same filesystem
        # checks, but don't try to load libSystem or walk through a sticky /tmp.
        if sys.platform != 'darwin':
            patch = mock.patch.object(local, 'safe_acl')
            patch.start(); self.addCleanup(patch.stop)
            def portable(path, **kwargs):
                # Test fixture parents only; deployment path still has full checks.
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    info = local.checked_info(fd, directory=True, owned=True,
                                              private=kwargs.get('private', False))
                    self.assertTrue(stat.S_ISDIR(info.st_mode))
                    return fd
                except BaseException:
                    os.close(fd)
                    raise
            patch = mock.patch.object(local, 'open_directory', side_effect=portable)
            patch.start(); self.addCleanup(patch.stop)

    def test_read_exact_pin(self):
        self.assertEqual(local.read_pin(), PIN)

    def test_reject_nonprivate_parent_and_writable_pin(self):
        for mode in (0o755, 0o710, 0o770):
            self.pin.parent.chmod(mode)
            with self.assertRaises(ValueError):
                local.read_pin()
        self.pin.parent.chmod(0o700)
        for mode in (0o620, 0o602, 0o4600):
            self.pin.chmod(mode)
            with self.assertRaises(ValueError):
                local.read_pin()

    def test_missing_symlink_hardlink_fifo_and_oversized_pin(self):
        self.pin.unlink()
        with self.assertRaises(OSError):
            local.read_pin()
        target = self.home / 'public.json'
        target.write_text(json.dumps(PIN))
        self.pin.symlink_to(target)
        with self.assertRaises(OSError):
            local.read_pin()
        self.pin.unlink()
        os.link(target, self.pin)
        with self.assertRaises(ValueError):
            local.read_pin()
        self.pin.unlink()
        os.mkfifo(self.pin)
        with self.assertRaises(ValueError):
            local.read_pin()
        self.pin.unlink()
        self.pin.write_bytes(b'x' * 1025)
        with mock.patch.object(local.os, 'read', side_effect=AssertionError('must not read')):
            with self.assertRaises(ValueError):
                local.read_pin()

    @unittest.skipUnless(sys.platform == 'darwin', 'full absolute descriptor traversal on macOS')
    def test_no_symlink_ancestor_or_writable_ancestor(self):
        real = self.pin.parent.with_name('real')
        self.pin.parent.rename(real)
        self.pin.parent.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            local.read_pin()
        self.pin.parent.unlink()
        real.rename(self.pin.parent)
        self.pin.parent.parent.chmod(0o770)
        with self.assertRaises(ValueError):
            local.read_pin()

    def test_reject_foreign_file_owner(self):
        original = local.os.fstat
        def foreign(fd):
            value = original(fd)
            if stat.S_ISREG(value.st_mode):
                return types.SimpleNamespace(st_mode=value.st_mode, st_uid=os.getuid() + 1)
            return value
        with mock.patch.object(local.os, 'fstat', side_effect=foreign):
            with self.assertRaises(ValueError):
                local.read_pin()

    def test_growth_is_bounded_and_rejected(self):
        original = local.os.read
        requests = []
        def grow(fd, count):
            if not requests:
                with self.pin.open('ab') as stream:
                    stream.write(b'x' * 2048)
            requests.append(count)
            return original(fd, count)
        initial = self.pin.stat().st_size
        with mock.patch.object(local.os, 'read', side_effect=grow):
            with self.assertRaises(ValueError):
                local.read_pin()
        self.assertEqual(sum(requests), initial + 1)

    def test_truncation_and_change_after_eof_rejected(self):
        original = local.os.read
        def truncate(fd, count):
            self.pin.write_bytes(b'')
            return original(fd, count)
        with mock.patch.object(local.os, 'read', side_effect=truncate):
            with self.assertRaises(ValueError):
                local.read_pin()
        self.pin.write_text(json.dumps(PIN))
        def change_after_eof(fd, count):
            data = original(fd, count)
            if not data:
                with self.pin.open('ab') as stream:
                    stream.write(b'x')
            return data
        with mock.patch.object(local.os, 'read', side_effect=change_after_eof):
            with self.assertRaises(ValueError):
                local.read_pin()


class VerificationTests(FilesystemTests):
    def setUp(self):
        super().setUp()
        self.app = self.home / local.APP_RELATIVE
        self.contents = self.app / 'Contents'
        self.executable = self.contents / 'MacOS/TailgateReview'
        self.executable.parent.mkdir(parents=True, mode=0o700)
        self.executable.write_bytes(b'synthetic executable; never launched')
        self.executable.chmod(0o700)
        (self.contents / 'Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': local.IDENTIFIER, 'CFBundleExecutable': 'TailgateReview'}))
        self.display = ('Identifier=' + local.IDENTIFIER + '\n'
                        'CodeDirectory v=20500 size=123 flags=0x10000(runtime) hashes=1+1 location=embedded\n'
                        'CDHash=' + PIN['cdhash'] + '\nTeamIdentifier=not set\n').encode()
        self.dr = ('designated => ' + local.designated_requirement(CERTIFICATE) + '\n').encode()
        self.entitlements = b''
        self.certificate = CERTIFICATE
        self.extra_certificate = False
        self.commands = []
        self.ordinary = mock.patch.object(local, 'ordinary_user')
        self.ordinary.start(); self.addCleanup(self.ordinary.stop)
        self.tool = mock.patch.object(local, 'command', side_effect=self.codesign)
        self.tool.start(); self.addCleanup(self.tool.stop)

    def codesign(self, arguments):
        self.commands.append([str(x) for x in arguments])
        if '--extract-certificates' in arguments:
            prefix = str(arguments[arguments.index('--extract-certificates') + 1])
            Path(prefix + '0').write_bytes(self.certificate)
            if self.extra_certificate:
                Path(prefix + '1').write_bytes(b'extra certificate')
        elif '--verbose=4' in arguments:
            return b'', self.display
        elif '-r-' in arguments:
            return b'', self.dr
        elif '--entitlements' in arguments:
            return self.entitlements, b''
        return b'', b''

    def test_valid_exact_installation_strict_verification_and_display(self):
        self.assertIsNone(local.verify_installation())
        requirement = '=' + local.designated_requirement(CERTIFICATE) + ' and cdhash H"' + PIN['cdhash'] + '"'
        for target in (self.app, self.executable):
            self.assertIn(['--verify', '--strict', '--all-architectures', '-R', requirement, str(target)], self.commands)
            self.assertIn(['--display', '-r-', str(target)], self.commands)
        self.assertFalse(any('--sign' in call for call in self.commands))

    def test_missing_independent_pin_precedes_bundle_or_tool_inspection(self):
        self.pin.unlink()
        with mock.patch.object(local, 'check_tree') as tree:
            with self.assertRaises(OSError):
                local.verify_installation()
        tree.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_wrong_leaf_pin_or_extra_certificate_chain(self):
        self.certificate = b'other public certificate'
        with self.assertRaises(ValueError):
            local.verify_installation()
        self.certificate = CERTIFICATE
        self.extra_certificate = True
        with self.assertRaises(ValueError):
            local.verify_installation()

    def test_cdhash_flags_identifier_team_and_duplicate_output_fail_closed(self):
        good = self.display
        for bad in [good.replace(b'a' * 40, b'b' * 40),
                    good.replace(b'0x10000(runtime)', b'0x0(none)'),
                    good.replace(b'0x10000(runtime)', b'0x10002(adhoc,runtime)'),
                    good.replace(local.IDENTIFIER.encode(), b'dev.tailgate.mac'),
                    good.replace(b'not set', b'ABCDEFGHIJ'), good + b'CDHash=' + b'a' * 40 + b'\n']:
            self.display = bad
            with self.subTest(display=bad), self.assertRaises(ValueError):
                local.verify_installation()

    def test_entitlements_even_empty_blob_and_weak_dr_rejected(self):
        self.entitlements = plistlib.dumps({})
        with self.assertRaises(ValueError):
            local.verify_installation()
        self.entitlements = b''
        self.dr = b'designated => identifier "dev.tailgate.local-review"\n'
        with self.assertRaises(ValueError):
            local.verify_installation()

    def test_profile_and_alternate_plist_rejected_before_tool(self):
        for name in ('embedded.provisionprofile', 'embedded.mobileprovision'):
            path = self.contents / name
            path.write_bytes(b'synthetic profile')
            with self.assertRaises(ValueError):
                local.verify_installation()
            path.unlink()
        (self.contents / 'Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': local.IDENTIFIER, 'CFBundleExecutable': '/bin/true'}))
        with self.assertRaises(ValueError):
            local.verify_installation()
        self.assertEqual(self.commands, [])

    def test_symlink_or_group_writable_app_entry_rejected(self):
        path = self.contents / 'alias'
        path.symlink_to(self.executable)
        with self.assertRaises((ValueError, OSError)):
            local.verify_installation()
        path.unlink()
        self.executable.chmod(0o770)
        with self.assertRaises(ValueError):
            local.verify_installation()

    def test_codesign_failure_rejected(self):
        with mock.patch.object(local, 'command', side_effect=ValueError('redacted')):
            with self.assertRaises(ValueError):
                local.verify_installation()


@unittest.skipUnless(sys.platform == 'darwin', 'Swift/macOS descriptor implementation')
class SwiftPinTests(unittest.TestCase):
    def test_swift_pin_reader_with_only_synthetic_files(self):
        # Compile a same-file private test entry point. It calls readPin with a
        # fixture home, NEVER validate(), Keychain, or Security signature APIs.
        with tempfile.TemporaryDirectory(prefix='tailgate-swift-pin-') as directory:
            root = Path(directory).resolve()
            source = root / 'LocalInstallProbe.swift'
            source.write_text((ROOT / 'Sources/TailgateLive/LocalInstall.swift').read_text() + '''
@main struct OfflinePinProbe {
    @MainActor static func main() { LocalInstall.probe(CommandLine.arguments[1]) }
}
extension LocalInstall {
    static func probe(_ path: String) {
        do { _ = try readPin(home: URL(fileURLWithPath: path)); exit(0) }
        catch { exit(2) }
    }
}
''')
            executable = root / 'pin-probe'
            built = subprocess.run(['/usr/bin/swiftc', '-parse-as-library', str(source),
                str(ROOT / 'Sources/TailgateLive/MacTrust.swift'), '-o', str(executable)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
            self.assertEqual(built.returncode, 0, built.stderr.decode())
            home = root / 'home'
            pin = home / local.PIN_RELATIVE
            pin.parent.mkdir(parents=True, mode=0o700)
            def check(raw, code):
                pin.write_bytes(raw)
                result = subprocess.run([str(executable), str(home)], stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, timeout=5)
                self.assertEqual(result.returncode, code, (raw, result.stderr))
                self.assertEqual(result.stdout, b'')
            check(json.dumps(PIN).encode(), 0)
            check(json.dumps(dict(PIN, cdhash='A' * 40)).encode(), 0)
            for value in [dict(PIN, extra=1), dict(PIN, version=True), dict(PIN, version=1.0),
                          dict(PIN, cdhash='g' * 40), dict(PIN, certificate_sha256='a' * 63), []]:
                check(json.dumps(value).encode(), 2)
            for raw in [b'', b'x' * 1025, b'{}', json.dumps(PIN).replace(
                    '"version": 1', '"version": 1, "version": 1').encode()]:
                check(raw, 2)
            pin.parent.chmod(0o755)
            check(json.dumps(PIN).encode(), 2)
            pin.parent.chmod(0o700)
            target = pin.with_name('other.json')
            pin.rename(target)
            pin.symlink_to(target)
            result = subprocess.run([str(executable), str(home)], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=5)
            self.assertEqual(result.returncode, 2)


class UserAndToolTests(unittest.TestCase):
    def test_ordinary_gui_user_only(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(local.sys, 'platform', 'darwin'))
            stack.enter_context(mock.patch.dict(os.environ, {}, clear=True))
            for name, value in [('getuid', 501), ('geteuid', 501), ('getgid', 20), ('getegid', 20)]:
                stack.enter_context(mock.patch.object(local.os, name, return_value=value))
            stack.enter_context(mock.patch.object(local.os, 'stat', return_value=types.SimpleNamespace(st_uid=501)))
            local.ordinary_user()
            for name, value in [('getuid', 0), ('geteuid', 0), ('getegid', 0)]:
                with mock.patch.object(local.os, name, return_value=value), self.assertRaises(ValueError):
                    local.ordinary_user()
            with mock.patch.object(local.os, 'stat', return_value=types.SimpleNamespace(st_uid=502)), self.assertRaises(ValueError):
                local.ordinary_user()
            with mock.patch.dict(os.environ, {'SUDO_USER': 'synthetic'}), self.assertRaises(ValueError):
                local.ordinary_user()

    def test_account_home_not_environment_and_clean_tool_environment(self):
        account = types.SimpleNamespace(pw_dir='/test-fixture/synthetic', pw_name='synthetic')
        with mock.patch.object(local.pwd, 'getpwuid', return_value=account), mock.patch.dict(os.environ, {
                'HOME': '/other', 'PYTHONPATH': '/other', 'DYLD_INSERT_LIBRARIES': '/other', 'HTTPS_PROXY': '/other'}):
            self.assertEqual(local.home(), Path('/test-fixture/synthetic'))
            self.assertEqual(local.safe_environment(), {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
                'HOME': '/test-fixture/synthetic', 'USER': 'synthetic', 'LOGNAME': 'synthetic', 'LANG': 'C', 'LC_ALL': 'C'})

    def test_tool_is_fixed_bounded_and_failure_diagnostics_not_exposed(self):
        def tool(args, **kwargs):
            self.assertEqual(args, ['/usr/bin/codesign', '--display', 'synthetic'])
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(kwargs['cwd'], '/')
            self.assertEqual(kwargs['timeout'], 15)
            kwargs['stderr'].write(b'private synthetic diagnostic')
            return types.SimpleNamespace(returncode=1)
        with mock.patch.object(local.subprocess, 'run', side_effect=tool):
            with self.assertRaisesRegex(ValueError, '^local installation$'):
                local.command(['--display', 'synthetic'])
        def excessive(args, **kwargs):
            kwargs['stdout'].write(b'x' * (local.MAX_OUTPUT + 1))
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(local.subprocess, 'run', side_effect=excessive):
            with self.assertRaises(ValueError):
                local.command(['--display', 'synthetic'])

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin ACL interface')
    def test_acl_allows_only_deny_entries(self):
        for tag, accepted in ((2, True), (1, False)):
            library = mock.MagicMock()
            library.acl_get_fd_np.return_value = 123
            calls = []
            def entry(_acl, selector, pointer):
                calls.append(selector)
                if len(calls) == 1:
                    pointer._obj.value = 456
                    return 0
                ctypes.set_errno(errno.EINVAL)
                return -1
            def get_tag(_entry, pointer):
                pointer._obj.value = tag
                return 0
            library.acl_get_entry.side_effect = entry
            library.acl_get_tag_type.side_effect = get_tag
            with mock.patch.object(local.ctypes, 'CDLL', return_value=library):
                if accepted:
                    local.safe_acl(10)
                    self.assertEqual(calls, [0, -1])
                else:
                    with self.assertRaises(ValueError):
                        local.safe_acl(10)
            library.acl_free.assert_called_once_with(123)


class LocalAdapterTests(unittest.TestCase):
    def test_private_injection_does_not_change_legacy_verifier(self):
        with mock.patch.object(local, 'home', return_value=Path('/test-fixture/synthetic')):
            adapter = local.submit_adapter()
        self.assertEqual(adapter.EXECUTABLE, '/test-fixture/synthetic/Applications/Tailgate Local Review.app/Contents/MacOS/TailgateReview')
        self.assertIs(adapter.verify_installation, local.verify_installation)
        legacy = local.load_adapter('tailgate-submit')
        self.assertEqual(legacy.EXECUTABLE, '/Applications/Tailgate.app/Contents/MacOS/TailgateReview')
        self.assertIsNot(legacy.verify_installation, local.verify_installation)
        self.assertEqual(local.load_adapter('tailgate-lookup').common().EXECUTABLE, legacy.EXECUTABLE)

    def test_submit_reuses_exact_receipt_filter_and_fixed_arguments(self):
        adapter = local.submit_adapter()
        child = types.SimpleNamespace()
        with mock.patch.object(adapter.sys, 'argv', ['tailgate-local-submit', '--wait']), \
                mock.patch.object(adapter, 'verify_installation') as verified, \
                mock.patch.object(adapter, 'acquire_lock', side_effect=lambda: os.open(os.devnull, os.O_RDONLY)), \
                mock.patch.object(adapter.subprocess, 'Popen', return_value=child) as launch, \
                mock.patch.object(adapter, 'wait_once', return_value=adapter.receipt('declined')):
            self.assertEqual(adapter.main(), adapter.receipt('declined'))
        verified.assert_called_once_with()
        args, kwargs = launch.call_args
        self.assertEqual(args[0], [adapter.EXECUTABLE, '--submit-and-wait'])
        self.assertEqual(kwargs['cwd'], '/')
        self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
        self.assertTrue(kwargs['close_fds'])
        self.assertEqual(adapter.parse_result(b'{"version":1,"status":"applied","secret":"not forwarded"}', 0), adapter.receipt('unknown'))
        self.assertEqual(adapter.parse_result(json.dumps(adapter.receipt('applied')).encode(), 0), adapter.receipt('applied'))

    def test_lookup_reuses_query_receipts_and_fixed_frame(self):
        lookup = local.load_adapter('tailgate-lookup')
        adapter = local.submit_adapter()
        lookup.common = lambda: adapter
        class Input(io.BytesIO):
            def close(self):
                self.frame = self.getvalue()
                super().close()
        child = types.SimpleNamespace(stdin=Input())
        with mock.patch.object(lookup.sys, 'argv', ['tailgate-local-lookup', '--name', 'demo-runner', '--fields', 'name']), \
                mock.patch.object(adapter, 'verify_installation') as verified, \
                mock.patch.object(adapter, 'acquire_lock', side_effect=lambda: os.open(os.devnull, os.O_RDONLY)), \
                mock.patch.object(lookup.subprocess, 'Popen', return_value=child) as launch, \
                mock.patch.object(lookup, 'wait_once', return_value=lookup.failure('declined')):
            self.assertEqual(lookup.main(), lookup.failure('declined'))
        verified.assert_called_once_with()
        self.assertEqual(launch.call_args[0][0], [adapter.EXECUTABLE, '--lookup-and-wait'])
        self.assertEqual(child.stdin.frame, b'TAILGATE-LOOKUP/1\ndemo-runner\nname\n')
        raw = b'{"version":1,"status":"disclosed","device":{"name":"other"}}'
        self.assertEqual(lookup.parse_result(raw, 0, 'demo-runner', 'name'), lookup.failure('unknown'))

    def test_verifier_failure_never_launches_or_echoes_diagnostics(self):
        adapter = local.submit_adapter()
        lookup = local.load_adapter('tailgate-lookup')
        lookup.common = lambda: adapter
        for module, arguments, expected in ((adapter, ['--wait'], adapter.receipt('rejected')),
                (lookup, ['--name', 'demo-runner', '--fields', 'name'], lookup.failure())):
            with mock.patch.object(module.sys, 'argv', ['local-wrapper'] + arguments), \
                    mock.patch.object(adapter, 'acquire_lock', side_effect=lambda: os.open(os.devnull, os.O_RDONLY)), \
                    mock.patch.object(adapter, 'verify_installation', side_effect=ValueError('synthetic private context')), \
                    mock.patch.object(module.subprocess, 'Popen') as launch:
                self.assertEqual(module.main(), expected)
            launch.assert_not_called()

    def test_invalid_cli_offline_executables_reject_and_no_raw_output(self):
        for wrapper, arguments, expected in (
                ('tailgate-local-submit', ['--executable', '/bin/true'], {'version': 1, 'status': 'rejected', 'write_outcome': 'not_attempted', 'enrollment': 'not_confirmed'}),
                ('tailgate-local-lookup', ['--list-all'], {'version': 1, 'status': 'rejected'})):
            result = subprocess.run([str(ROOT / 'Scripts' / wrapper)] + arguments, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
                                    env={'PATH': '/usr/bin:/bin', 'HOME': '/synthetic-no-access', 'PYTHONPATH': '/not-used'})
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout), expected)
            self.assertEqual(result.stderr, b'')


if __name__ == '__main__':
    unittest.main()
