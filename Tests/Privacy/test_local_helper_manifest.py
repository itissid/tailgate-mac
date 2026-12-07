"""Scratch-only manifest state/atomic tests. No real install, keys or XPC.

Callbacks stand in for the integrating installer's independently verified signed
artifacts and quiescence. These tests do not establish code identity or same-UID
isolation. Darwin no-replace publication is exercised on ordinary scratch files.
"""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'Scripts/local-helper-manifest.py'
spec = importlib.util.spec_from_file_location('local_helper_manifest', SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class HelperManifestTests(unittest.TestCase):
    def setUp(self):
        if os.getuid() == 0:
            self.skipTest('Scratch metadata requires an ordinary caller')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.store = self.root / 'pins'
        self.store.mkdir(mode=0o700)
        self.candidate = m.initial(ui_cdhash='a' * 40, certificate_sha256='b' * 64,
                                   helper_sha256='c' * 64, helper_cdhash='d' * 40)
        self.verified = mock.Mock(return_value=True)
        self.quiet = mock.Mock(return_value=True)

    def begin_create(self, directory, candidate):
        return m.begin_create(directory, candidate, fresh_install_verified=lambda: True)

    def create(self):
        self.begin_create(self.store, self.candidate)
        return m.finish(self.store, self.candidate, artifacts_verified=self.verified, quiescent=self.quiet)

    def allowed(self, manifest, **overrides):
        values = {k: manifest[k] for k in ('generation', 'ui_cdhash', 'helper_sha256',
                                          'helper_cdhash', 'certificate_sha256')}
        values.update(overrides)
        return m.permits(manifest, **values)

    def test_closed_plain_json_schema_and_canonical_roundtrip(self):
        self.assertEqual(m.parse(m.canonical(self.candidate)), self.candidate)
        self.assertEqual(self.candidate['generation'], '00000000000000000001')
        self.assertEqual(self.candidate['helper_relative_path'], m.HELPER_RELATIVE_PATH)
        self.assertNotIn('secret', json.dumps(self.candidate))
        malformed = [dict(self.candidate, version=True), dict(self.candidate, version=2),
                     dict(self.candidate, state='installed'), dict(self.candidate, extra='anything'),
                     dict(self.candidate, generation='1'), dict(self.candidate, generation=1),
                     dict(self.candidate, generation='0' * 20),
                     dict(self.candidate, generation=str(m.MAX_GENERATION + 1)),
                     dict(self.candidate, generation='00000000000000000002'),
                     dict(self.candidate, previous_ui_cdhash='e' * 40),
                     dict(self.candidate, ui_bundle_id='dev.other'),
                     dict(self.candidate, helper_bundle_id='dev.other'),
                     dict(self.candidate, helper_relative_path='../helper'),
                     dict(self.candidate, helper_relative_path='Contents/MacOS/helper'),
                     dict(self.candidate, certificate_sha256='B' * 64),
                     dict(self.candidate, helper_sha256='0' * 63),
                     dict(self.candidate, helper_cdhash='q' * 40),
                     {k: v for k, v in self.candidate.items() if k != 'state'}]
        for value in malformed:
            with self.subTest(value=value), self.assertRaises(m.ManifestRejected):
                m.validate(value)

    def test_duplicates_bad_encoding_and_oversized_data_fail_closed(self):
        data = m.canonical(self.candidate)
        for bad in [b'', data + b'\xff', b'{' + data[1:-2] + b',"state":"ready"}',
                    b'x' * (m.MAX_MANIFEST + 1), b'{}', b'[]', b'null']:
            with self.subTest(bad=bad[:20]), self.assertRaises(m.ManifestRejected):
                m.parse(bad)

    def test_blocked_candidate_is_not_permission(self):
        self.assertFalse(self.allowed(self.candidate))
        self.begin_create(self.store, self.candidate)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        self.assertFalse((self.store / m.LOCK_NAME).exists())
        self.assertEqual(os.stat(self.store / m.MANIFEST_NAME).st_mode & 0o777, 0o600)

    def test_create_complete_then_rotate_uses_exact_new_peer_and_generation(self):
        ready = self.create()
        self.assertEqual(m.read_ready(self.store), ready)
        self.assertTrue(self.allowed(ready))
        blocked = m.begin_rotation(self.store, ready, ui_cdhash='e' * 40)
        self.assertEqual(blocked['previous_ui_cdhash'], ready['ui_cdhash'])
        self.assertEqual(blocked['generation'], '00000000000000000002')
        for key in ('helper_sha256', 'helper_cdhash', 'helper_relative_path',
                    'certificate_sha256', 'helper_bundle_id'):
            self.assertEqual(blocked[key], ready[key])
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        new = m.finish(self.store, blocked, artifacts_verified=self.verified, quiescent=self.quiet)
        self.assertTrue(self.allowed(new))
        self.assertFalse(self.allowed(new, ui_cdhash=ready['ui_cdhash']))
        self.assertFalse(self.allowed(new, generation=ready['generation']))
        self.assertFalse(self.allowed(new, helper_sha256='f' * 64))
        self.assertFalse(self.allowed(new, helper_cdhash='f' * 40))
        self.assertFalse(self.allowed(new, certificate_sha256='f' * 64))
        self.assertEqual(self.quiet.call_count, 4)
        self.verified.assert_called_with(blocked)
        with self.assertRaises(m.ManifestRejected):
            m.rotation(new, ui_cdhash=ready['ui_cdhash'])

    def test_noop_downgrade_and_helper_rotation_are_not_this_library_interface(self):
        ready = self.create()
        with self.assertRaises(m.ManifestRejected):
            m.rotation(ready, ui_cdhash=ready['ui_cdhash'])
        with self.assertRaises(TypeError):
            m.rotation(ready, ui_cdhash='e' * 40, helper_cdhash='f' * 40)
        maximum = dict(ready, generation='%020d' % m.MAX_GENERATION,
                       previous_ui_cdhash='f' * 40)
        with self.assertRaises(m.ManifestRejected):
            m.rotation(maximum, ui_cdhash='e' * 40)
        with self.assertRaises(m.ManifestRejected):
            m.finish(self.store, ready, artifacts_verified=self.verified, quiescent=self.quiet)

    def test_nonquiescent_never_promotes_and_retains_failure_lock(self):
        self.begin_create(self.store, self.candidate)
        with self.assertRaises(m.ManifestRejected):
            m.finish(self.store, self.candidate, artifacts_verified=self.verified,
                     quiescent=lambda: False)
        self.verified.assert_not_called()
        self.assertTrue((self.store / m.LOCK_NAME).is_dir())
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        with self.assertRaises(FileExistsError):
            m.finish(self.store, self.candidate, artifacts_verified=self.verified, quiescent=self.quiet)

    def test_verifier_failure_and_nonliteral_boolean_never_promote(self):
        for result in (False, None, 1, 'verified'):
            store = self.root / ('pins-' + str(result))
            store.mkdir(mode=0o700)
            self.begin_create(store, self.candidate)
            with self.subTest(result=result), self.assertRaises(m.ManifestRejected):
                m.finish(store, self.candidate, artifacts_verified=lambda _: result,
                         quiescent=self.quiet)
            with self.assertRaises(m.ManifestRejected):
                m.read_ready(store)

    def test_second_quiescence_recheck_blocks_late_process_launch(self):
        self.begin_create(self.store, self.candidate)
        quiet = mock.Mock(side_effect=[True, False])
        with self.assertRaises(m.ManifestRejected):
            m.finish(self.store, self.candidate, artifacts_verified=self.verified, quiescent=quiet)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        self.assertEqual(quiet.call_count, 2)

    def test_exceptions_are_not_repaired_or_retried(self):
        self.begin_create(self.store, self.candidate)
        def error(_):
            raise RuntimeError('synthetic verifier stopped')
        with self.assertRaises(RuntimeError):
            m.finish(self.store, self.candidate, artifacts_verified=error, quiescent=self.quiet)
        self.assertTrue((self.store / m.LOCK_NAME).is_dir())
        self.assertEqual(m.parse((self.store / m.MANIFEST_NAME).read_bytes())['state'], 'blocked')

    def test_stale_expected_generation_cannot_replace_manifest(self):
        ready = self.create()
        actual = m.begin_rotation(self.store, ready, ui_cdhash='e' * 40)
        with self.assertRaises(m.ManifestRejected):
            m.begin_rotation(self.store, ready, ui_cdhash='f' * 40)
        self.assertEqual(m.parse((self.store / m.MANIFEST_NAME).read_bytes()), actual)

    def test_crash_after_ready_rename_still_blocks_all_reads(self):
        self.begin_create(self.store, self.candidate)
        publish = m._publish
        def fail_after(parent, value, *, replacing):
            publish(parent, value, replacing=replacing)
            raise OSError('synthetic crash after atomic rename')
        with mock.patch.object(m, '_publish', fail_after), self.assertRaises(OSError):
            m.finish(self.store, self.candidate, artifacts_verified=self.verified, quiescent=self.quiet)
        self.assertEqual(m.parse((self.store / m.MANIFEST_NAME).read_bytes())['state'], 'ready')
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)

    def test_missing_truncated_and_unsafe_files_are_not_ready(self):
        with self.assertRaises(FileNotFoundError):
            m.read_ready(self.store)
        for content, mode in [(b'{', 0o600), (m.canonical(dict(self.candidate, state='ready')), 0o644)]:
            file = self.store / m.MANIFEST_NAME
            file.write_bytes(content)
            file.chmod(mode)
            with self.assertRaises(m.ManifestRejected):
                m.read_ready(self.store)

    def test_symlink_file_directory_and_hardlink_are_rejected(self):
        ready = self.create()
        file = self.store / m.MANIFEST_NAME
        target = self.root / 'target'
        file.rename(target)
        file.symlink_to(target)
        with self.assertRaises(OSError):
            m.read_ready(self.store)
        file.unlink()
        os.link(target, file)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        file.unlink()
        alias = self.root / 'alias'
        alias.symlink_to(self.store, target_is_directory=True)
        with self.assertRaises(OSError):
            m.read_ready(alias)
        self.assertEqual(m.parse(target.read_bytes()), ready)

    def test_private_directory_and_preexisting_lock_fail_without_removing_state(self):
        self.create()
        self.store.chmod(0o755)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        self.store.chmod(0o700)
        (self.store / m.LOCK_NAME).symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        with self.assertRaises(FileExistsError):
            m.begin_rotation(self.store, dict(self.candidate, state='ready'), ui_cdhash='f' * 40)
        self.assertTrue((self.store / m.LOCK_NAME).is_symlink())

    def test_granting_acl_rejection_is_not_ignored(self):
        ready = self.create()
        with mock.patch.object(m, '_no_grants', side_effect=m.ManifestRejected()), self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)
        self.assertEqual(m.parse((self.store / m.MANIFEST_NAME).read_bytes()), ready)

    def test_initial_create_does_not_replace_existing_manifest(self):
        self.create()
        before = (self.store / m.MANIFEST_NAME).read_bytes()
        with self.assertRaises(m.ManifestRejected):
            self.begin_create(self.store, self.candidate)
        self.assertEqual((self.store / m.MANIFEST_NAME).read_bytes(), before)
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)

    def test_absent_pin_is_never_implicit_permission_for_fresh_authority(self):
        with self.assertRaises(TypeError):
            m.begin_create(self.store, self.candidate)
        with self.assertRaises(m.ManifestRejected):
            m.begin_create(self.store, self.candidate, fresh_install_verified=lambda: False)
        self.assertFalse((self.store / m.MANIFEST_NAME).exists())
        self.assertTrue((self.store / m.LOCK_NAME).is_dir())
        # No fallback from missing current manifest to generation one.
        other = self.root / 'absent-current'
        other.mkdir(mode=0o700)
        with self.assertRaises(FileNotFoundError):
            m.begin_rotation(other, dict(self.candidate, state='ready'), ui_cdhash='e' * 40)
        self.assertFalse((other / m.MANIFEST_NAME).exists())
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(other)

    def test_fsync_failure_after_lock_removal_reinstates_block(self):
        self.begin_create(self.store, self.candidate)
        real_sync = m.os.fsync
        calls = []
        def fsync(fd):
            calls.append(fd)
            # transaction start, staged file, published directory, then unlock.
            if len(calls) == 4:
                raise OSError('synthetic unlock durability failure')
            return real_sync(fd)
        with mock.patch.object(m.os, 'fsync', fsync), self.assertRaises(OSError):
            m.finish(self.store, self.candidate, artifacts_verified=self.verified, quiescent=self.quiet)
        self.assertTrue((self.store / m.LOCK_NAME).is_dir())
        with self.assertRaises(m.ManifestRejected):
            m.read_ready(self.store)

    def test_callback_cannot_rewrite_expected_pins_by_mutating_argument(self):
        self.begin_create(self.store, self.candidate)
        def verifier(value):
            value['helper_cdhash'] = 'f' * 40
            return True
        ready = m.finish(self.store, self.candidate, artifacts_verified=verifier, quiescent=self.quiet)
        self.assertEqual(ready['helper_cdhash'], self.candidate['helper_cdhash'])

    def test_side_effect_free_import_no_cli_or_external_signing(self):
        source = SCRIPT.read_text()
        self.assertNotIn('subprocess', source)
        self.assertNotIn('argparse', source)
        self.assertNotIn('if __name__', source)
        with mock.patch.object(m.os, 'open', side_effect=AssertionError('unexpected I/O')):
            candidate = m.initial(ui_cdhash='e' * 40, certificate_sha256='b' * 64,
                                  helper_sha256='c' * 64, helper_cdhash='d' * 40)
            self.assertFalse(self.allowed(candidate))


if __name__ == '__main__':
    unittest.main()
