"""Offline setup UX regressions: real LiveModel, synthetic callbacks only.

Compile LiveUI.swift itself with its production dependency modules in private
scratch, without changing the packaging-pinned SwiftPM manifest. Never activate a
trusted session or construct a View. No app, window, Keychain or network access.
Source checks below verify wiring, not rendered SwiftUI behavior.
"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LIVE_UI = ROOT / 'Sources/TailgateReview/LiveUI.swift'


class SetupFormWiringTests(unittest.TestCase):
    def test_save_does_not_unconditionally_clear_private_fields(self):
        source = LIVE_UI.read_text()
        save = source.split('    func saveConfiguration()', 1)[1].split('    func editProposal(', 1)[0]
        self.assertIsNone(re.search(r'defer\s*\{[^}]*clearCredentials\(', save),
                          'save must not clear credentials unconditionally')
        self.assertFalse('Credential fields have been cleared; correct the setup' in save,
                         'failure status must describe preserved input')

    def test_caption_does_not_claim_errors_clear_private_fields(self):
        self.assertFalse('Private input fields are cleared after every save attempt.' in LIVE_UI.read_text(),
                         'form caption must not claim failed attempts clear input')

    def test_setup_has_no_node_key_requirement_or_field(self):
        source = LIVE_UI.read_text()
        self.assertFalse('nodeKey' in source, 'policy setup must not require a node key')
        self.assertFalse('Pinned node key' in source, 'policy setup must not render a node-key field')

    def test_operator_button_and_controller_route_through_tested_save_transition(self):
        source = LIVE_UI.read_text()
        button = 'Button("Save setup privately on this Mac") { model.saveConfiguration() }'
        self.assertTrue(button in source, 'Save button must use the real model')
        wrapper = source.split('    func saveConfiguration()', 1)[1].split('    func saveConfiguration(using', 1)[0]
        self.assertTrue('try await backend.configure(setup)' in wrapper and 'self.setupSaved()' in wrapper
                        and 'self.setupFailed(error)' in wrapper,
                        'real async backend storage must share the tested state transition')
        self.assertNotIn('LiveController(', source, 'the model must not directly create credential authority')

    def test_view_close_and_inactive_hooks_clear_or_mask(self):
        source = LIVE_UI.read_text()
        self.assertTrue('.onDisappear { model.close() }' in source,
                        'closing the live view must clear its private form state')
        for event in ['NSApplication.didResignActiveNotification', 'NSWindow.didResignKeyNotification']:
            block = source.split(event, 1)[1].split('}', 1)[0]
            self.assertTrue('model.remaskCredentials()' in block,
                            'inactive events must remask revealed input')
        self.assertTrue('if phase != .active { model.remaskCredentials() }' in source,
                        'inactive scene phase must remask revealed input')

    def test_reveal_uses_same_input_without_keychain_readback_or_cleartext_editor(self):
        source = LIVE_UI.read_text()
        field = source.split('    private func credentialField(', 1)[1].split('\n}\n', 1)[0]
        self.assertTrue('SecureField(placeholder, text: text)' in field)
        self.assertTrue('Text(verbatim: text.wrappedValue)' in field)
        self.assertTrue('model.toggleCredentialVisibility(field)' in field)
        self.assertFalse('TextField(' in field, 'reveal must not introduce a second cleartext editor')
        self.assertFalse('controller.' in field, 'reveal must not read saved credentials')


@unittest.skipUnless(sys.platform == 'darwin', 'LiveModel uses the supported macOS SwiftUI toolchain')
class SetupFormBehaviorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='tailgate-setup-ux-')
        cls.addClassCleanup(cls.temp.cleanup)
        scratch = Path(cls.temp.name).resolve()
        scratch.chmod(0o700)
        cls.binary = scratch / 'setup-form-harness'
        cls.env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(scratch),
                   'TMPDIR': str(scratch) + '/', 'LANG': 'C', 'LC_ALL': 'C'}
        build = ['/usr/bin/swift', 'build', '--disable-automatic-resolution',
                 '--scratch-path', str(scratch / 'build')]
        result = subprocess.run(build + ['--target', 'TailgateLive'], cwd=ROOT,
                                env=cls.env, capture_output=True, text=True, timeout=180)
        if result.returncode != 0:
            raise AssertionError('Production dependencies did not build:\n' + result.stderr)
        result = subprocess.run(build + ['--show-bin-path'], cwd=ROOT, env=cls.env,
                                capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            raise AssertionError('Production dependency path was not resolved')
        products = Path(result.stdout.strip()).resolve()
        if not products.is_relative_to(scratch):
            raise AssertionError('Dependency build escaped private scratch')
        objects = sorted(products.glob('TailgateCore.build/*.swift.o'))
        objects += sorted(products.glob('TailgateLive.build/*.swift.o'))
        if not objects:
            raise AssertionError('Production dependencies have no object files')
        result = subprocess.run([
            '/usr/bin/swiftc', '-parse-as-library', '-module-cache-path', str(scratch / 'cache'),
            '-I', str(products / 'Modules'),
            str(LIVE_UI), str(ROOT / 'Sources/TailgateReview/HelperPolicyUI.swift'),
            str(ROOT / 'Sources/TailgateReview/LookupProvisionForm.swift'),
            str(ROOT / 'Tests/SetupUX/SetupFormHarness.swift'),
            *map(str, objects), '-o', str(cls.binary)
        ], cwd=scratch, env=cls.env, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError('Production LiveModel harness did not compile:\n' + result.stderr)

    def scenario(self, name):
        result = subprocess.run([str(self.binary), name], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, 'LiveModel scenario failed: ' + name)
        self.assertEqual(result.stdout, 'PASS\n')
        self.assertEqual(result.stderr, '')

    def test_blank_session_starts_masked(self):
        self.scenario('initial')

    def test_each_reveal_hide_preserves_text(self):
        self.scenario('reveal-hide')

    def test_switch_reveal_masks_other_fields_without_mutation(self):
        self.scenario('switch-reveal')

    def test_editing_revealed_input_survives_masking(self):
        self.scenario('edit-while-revealed')

    def test_failed_saves_retain_all_fields_remask_then_success_clears(self):
        self.scenario('failure-retry-success')

    def test_typed_configuration_error_also_retains_and_remasks(self):
        self.scenario('typed-failure')

    def test_success_clears_all_private_input_and_reveal_flags(self):
        self.scenario('success-clears')

    def test_close_clears_and_new_session_does_not_restore_input(self):
        self.scenario('close-clears')

    def test_collapse_remasks_without_discarding_input(self):
        self.scenario('collapse-remasks')

    def test_incomplete_save_does_not_call_storage_or_erase_input(self):
        self.scenario('incomplete-guard')

    def test_busy_guard_refuses_reveal_and_duplicate_save(self):
        self.scenario('busy-guard')

    def test_inactive_save_does_not_touch_authority_or_erase_input(self):
        self.scenario('inactive-save')

    def test_helper_only_local_factory_and_preserved_production_route(self):
        self.scenario('helper-no-fallback')

    def test_actual_helper_client_denied_source_never_opens_direct_authority(self):
        self.scenario('helper-real-client-source-denied')

    def test_helper_inert_until_action_and_missing_never_falls_back(self):
        self.scenario('helper-inert-missing')

    def test_helper_legacy_blocked_does_not_offer_replacement(self):
        self.scenario('helper-legacy-blocked')

    def test_helper_actual_async_save_failure_retains_then_success_clears(self):
        self.scenario('helper-save-retains')

    def test_helper_approval_is_exact_displayed_bytes_and_tap_only(self):
        self.scenario('helper-review-approval')

    def test_helper_discard_closes_remote_session_and_removes_approval(self):
        self.scenario('helper-discard-revokes')

    def test_helper_cancel_suspended_prepare_revokes_remote_review(self):
        self.scenario('helper-cancel-suspended')

    def test_helper_close_suspended_save_cannot_restore_credentials_or_state(self):
        self.scenario('helper-close-suspended-save')

    def test_helper_altered_review_reply_cannot_enable_approval(self):
        self.scenario('helper-reject-altered-review')


if __name__ == '__main__':
    unittest.main()
