"""Actual agent-window model tests with synthetic local callbacks only.

No views, stdio session, real app, XPC service, Keychain, credentials or network.
The shared facade is compiled directly; Package.swift stays unchanged. Source
checks are wiring evidence, not rendering or native XPC peer verification.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / 'Sources/TailgateReview'


class AgentWindowWiringTests(unittest.TestCase):
    def test_policy_window_uses_shared_facade_not_a_direct_controller(self):
        source = (UI / 'SubmissionWindow.swift').read_text()
        self.assertNotIn('LiveController(', source)
        self.assertIn('try PolicyUIBackendFactory.open()', source)
        self.assertIn('var review: PolicyUIReview?', source)
        self.assertIn('try await controller.approve(plan)', source)
        self.assertIn('Text(verbatim: review.text)', source)

    def test_local_submission_refuses_before_backend_or_input(self):
        source = (UI / 'SubmissionWindow.swift').read_text()
        start = source.split('    func start()', 1)[1].split('    private func anotherInstance', 1)[0]
        self.assertLess(start.index('guard !readOnly'), start.index('receiveSubmission()'))
        prepare = source.split('    func prepare()', 1)[1].split('    func approve()', 1)[0]
        self.assertLess(prepare.index('guard !readOnly'), prepare.index('try backendFactory()'))
        approve = source.split('    func approve()', 1)[1].split('    static func executionReceipt', 1)[0]
        self.assertLess(approve.index('guard !readOnly'), approve.index('try await controller.approve(plan)'))

    def test_lookup_local_refusal_precedes_authority_construction(self):
        source = (UI / 'LookupWindow.swift').read_text()
        fetch = source.split('    func fetch()', 1)[1].split('    func approve()', 1)[0]
        self.assertLess(fetch.index('bundleIdentifier != PolicyUIBackendFactory.localIdentifier'),
                        fetch.index('try controllerFactory()'))
        self.assertIn('self.receive(bytes)', source)


@unittest.skipUnless(sys.platform == 'darwin', 'macOS SwiftUI models')
class AgentWindowBehaviorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='tailgate-agent-window-ux-')
        cls.addClassCleanup(cls.temp.cleanup)
        scratch = Path(cls.temp.name).resolve()
        scratch.chmod(0o700)
        cls.env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(scratch),
                   'TMPDIR': str(scratch) + '/', 'LANG': 'C', 'LC_ALL': 'C'}
        cls.binary = scratch / 'agent-windows'
        # Reuse the manifest's normal build; no synthetic dependency graph or
        # replacement Core/Live classes. No executable is launched by swift build.
        build = ['/usr/bin/swift', 'build', '--disable-automatic-resolution']
        result = subprocess.run(build + ['--target', 'TailgateLive'], cwd=ROOT,
                                env=cls.env, capture_output=True, text=True, timeout=180)
        if result.returncode:
            raise AssertionError('Production dependencies failed to build:\n' + result.stderr)
        result = subprocess.run(build + ['--show-bin-path'], cwd=ROOT, env=cls.env,
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise AssertionError('Production dependency path unavailable')
        products = Path(result.stdout.strip()).resolve()
        if not products.is_relative_to(ROOT / '.build'):
            raise AssertionError('Unexpected build location')
        objects = sorted(products.glob('TailgateCore.build/*.swift.o'))
        objects += sorted(products.glob('TailgateLive.build/*.swift.o'))
        if not objects:
            raise AssertionError('Production objects unavailable')
        result = subprocess.run([
            '/usr/bin/swiftc', '-parse-as-library', '-module-cache-path', str(scratch / 'cache'),
            '-I', str(products / 'Modules'),
            str(UI / 'HelperPolicyUI.swift'), str(UI / 'SubmissionWindow.swift'), str(UI / 'LookupWindow.swift'),
            str(ROOT / 'Tests/AgentWindowUX/AgentWindowHarness.swift'),
            *map(str, objects), '-o', str(cls.binary)
        ], cwd=scratch, env=cls.env, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError('Actual agent-window model harness did not compile:\n' + result.stderr)

    def scenario(self, name):
        result = subprocess.run([str(self.binary), name], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, 'Model scenario failed: ' + name)
        self.assertEqual(result.stdout, 'PASS\n')
        self.assertEqual(result.stderr, '')


def _scenario(name):
    def run(self):
        self.scenario(name)
    return run


for _name in ['missing-helper', 'exact-review', 'unconfigured', 'prepare-denied',
              'reader-error', 'approval-unknown', 'disconnect-before-approve',
              'expired-review', 'expired-session', 'other-instance', 'cancel-prepare',
              'cancel-approval', 'local-lookup-rejected', 'helper-facade-readonly', 'local-submission-rejected',
              'cancel-before-task', 'developer-route']:
    setattr(AgentWindowBehaviorTests, 'test_' + _name.replace('-', '_'), _scenario(_name))


if __name__ == '__main__':
    unittest.main()
