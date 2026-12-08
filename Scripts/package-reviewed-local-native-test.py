#!/usr/bin/python3
"""Opt-in native PACKAGING test; dummy signer only, never installs or launches.

Requires a pre-existing rcodesign executable and independently supplied SHA256;
never downloads it. Builds a Git archive of committed HEAD (NOT worktree edits).
Test-only sign_bundle/signing_keychain adapters use a newly generated one-day PEM
identity, with no Keychain import, trust changes, GUI or operator signer. Every
byte reader, payload comparison and native signature verifier is production code.
The production /usr/bin/codesign signing command is covered by structural tests;
this exercises native trust verification, not that command's Keychain interaction.
Retains a private scratch root (including disposable private key) for inspection.
These test artifacts are NOT a reviewed final release or deployment authority.

  /usr/bin/python3 -I -B Scripts/package-reviewed-local-native-test.py \
    --rcodesign /absolute/existing/rcodesign --rcodesign-sha256 <independent-pin>
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(args, cwd):
    result = subprocess.run([str(x) for x in args], cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=True,
                            env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(cwd),
                                 'TMPDIR': str(cwd) + '/', 'LANG': 'C', 'LC_ALL': 'C'})
    return result.stdout


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--rcodesign', required=True)
    parser.add_argument('--rcodesign-sha256', required=True)
    args = parser.parse_args(argv)
    assert sys.platform == 'darwin' and os.getuid() != 0 and os.getuid() == os.geteuid()
    assert not any(k in os.environ for k in ('SUDO_USER', 'SUDO_UID', 'SUDO_COMMAND'))
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix='TailgateReviewedPackageNative.', dir='/private/tmp'))
    script = Path(__file__).with_name('package-reviewed-local.py')
    spec = importlib.util.spec_from_file_location('reviewed_native_packager', script)
    p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
    signer = p.layout._path(args.rcodesign)
    signer_bytes = p.base.read_file(signer, 128 * 1024 * 1024, private=False)
    assert p.base.digest(signer_bytes) == p.base.pin(args.rcodesign_sha256)
    repo = script.parent.parent.resolve()
    commit = run(['/usr/bin/git', '-C', repo, 'rev-parse', 'HEAD'], root).decode('ascii').strip()
    archive = root / 'source.tar'
    run(['/usr/bin/git', '-C', repo, 'archive', '--format=tar', '--output=' + str(archive), commit], root)
    archive.chmod(0o600)
    staged = p.main(['--stage', '--archive', str(archive), '--archive-sha256',
                     p.base.digest(archive.read_bytes()), '--commit', commit, '--output', str(root / 'stage')])
    config = root / 'certificate.cnf'
    p.base.write_file(config, b'[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
        b'[dn]\nCN=Disposable Reviewed Packaging Test\n[ext]\nbasicConstraints=critical,CA:FALSE\n'
        b'keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\n')
    run(['/usr/bin/openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1',
         '-config', config, '-keyout', root / 'key.pem', '-out', root / 'cert.pem'], root)
    run(['/usr/bin/openssl', 'x509', '-in', root / 'cert.pem', '-outform', 'DER', '-out', root / 'cert.der'], root)
    cert = (root / 'cert.der').read_bytes()
    identity, certpin = hashlib.sha1(cert).hexdigest(), p.base.digest(cert)
    for role, identifier in (('ui', p.layout.UI_ID), ('helper', p.layout.HELPER_ID)):
        run(['/usr/bin/csreq', '-r', '=' + p.base.requirement(identifier, identity), '-b', root / (role + '.req')], root)
    sign_events = []
    def dummy_sign(bundle, identifier, a, keychain, work):
        assert a.identity == identity and keychain is None
        assert p.base.digest(p.base.read_file(signer, 128 * 1024 * 1024, private=False)) == args.rcodesign_sha256
        role = 'ui' if identifier == p.layout.UI_ID else 'helper'
        run([signer, 'sign', '--shallow', '--pem-file', root / 'key.pem', '--pem-file', root / 'cert.pem',
             '--timestamp-url', 'none', '--code-requirements-file', root / (role + '.req'),
             '--code-signature-flags', 'runtime', bundle], root)
        sign_events.append(role)
    p.base.signing_keychain = lambda: None
    p.base.sign_bundle = dummy_sign
    common = ['--certificate', str(root / 'cert.der'), '--certificate-sha256', certpin, '--identity', identity]
    signed = p.main(['--sign', '--artifact', str(root / 'stage'), '--artifact-sha256', staged['artifact_sha256'],
                     '--receipt-sha256', staged['receipt_sha256'], '--output', str(root / 'signed')] + common)
    verify_args = ['--verify', '--artifact', str(root / 'signed'), '--artifact-sha256', signed['artifact_sha256'],
                   '--receipt-sha256', signed['receipt_sha256']] + common
    verified = p.main(verify_args)
    assert verified['status'] == 'verified-reviewed-local' and sign_events == ['helper', 'ui']
    # Wrong independently supplied pins must fail, including actual CDHash pins
    # inside a newly pinned receipt. No native verifier is stubbed.
    rejected = []
    for option in ('--artifact-sha256', '--receipt-sha256', '--certificate-sha256', '--identity'):
        bad = list(verify_args)
        bad[bad.index(option) + 1] = '0' * (40 if option == '--identity' else 64)
        try: p.main(bad)
        except ValueError: rejected.append(option)
        else: raise AssertionError('bad pin accepted')
    receipt = root / 'signed/receipt.json'
    original = receipt.read_bytes()
    for role in ('ui', 'helper'):
        record = json.loads(original); record[role + '_cdhash'] = '0' * 40
        receipt.write_bytes(p.base.canonical(record))
        bad = list(verify_args)
        bad[bad.index('--receipt-sha256') + 1] = p.base.digest(receipt.read_bytes())
        try: p.main(bad)
        except ValueError: rejected.append(role + '_cdhash')
        else: raise AssertionError('bad native build pin accepted')
        finally: receipt.write_bytes(original)
    result = {'format': 1, 'status': 'passed', 'scope': 'committed-HEAD-packaging-with-disposable-signer',
              'commit': commit, 'sign_events': sign_events, 'negative_checks': rejected,
              'stage': staged, 'signed': signed, 'verified': verified,
              'installed': False, 'keychain_access': False, 'scratch': str(root)}
    p.base.write_file(root / 'result.json', p.base.canonical(result))
    return result


if __name__ == '__main__':
    print(json.dumps(main(sys.argv[1:]), sort_keys=True))
