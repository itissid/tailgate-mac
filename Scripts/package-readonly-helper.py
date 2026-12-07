#!/usr/bin/python3
"""Operator-only, offline two-executable package builder. Never installs or launches.

Run with /usr/bin/python3 -I -B. --stage builds only reviewed Git archive inputs;
--sign copies that stage, signs inner then outer; --verify checks both signatures.
Optional --reuse-helper takes an independently pinned *signed* .xpc bundle and
never signs it. Its payload must equal this stage's reviewed helper payload.

Each NEW output contains package/TailgateLocalReview.app and receipt.json. The
installer's closed-layout root is output/package. artifact_sha256 is exactly
package-helper-layout.tree_pin(files), excluding the external receipt. Retain
receipt_sha256 independently too: the receipt is provenance, not signed authority.
No timestamps/temporary paths enter the receipt. Reproducibility is scoped to the
same native architecture, CLT/SDK and source; certificate signature bytes can vary.
No package grants write admission, creates trust, imports keys, or reads secrets.
Outputs must be NEW under a private owned parent (e.g. /private/tmp/<0700>/stage,
not symlinked /tmp). Failures can retain incomplete output; never install it.
The packaging receipt is NOT the installer's separate operator admission receipt.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


layout = _load('readonly_package_layout', 'package-helper-layout.py')
rotation = _load('readonly_package_native', 'rotate-local-helper.py')
# Same reviewed, plugin/dependency/resource-free Package.swift as the legacy tool.
# Do not derive this approval from an archive or mutable working-tree manifest.
PACKAGE_SHA256 = '57d86bb5fc56c05c6833e2d8e608a8351447c5c17f5bb08a3af0c6cf70d9ab6d'
MAX_SOURCE = 64 * 1024 * 1024
TARGETS = {'TailgateCore', 'TailgateLive', 'TailgateReview', 'TailgateAuthority',
           'TailgateTrial', 'TailgatePreview'}
TEST_TARGETS = {'TailgateCoreTests', 'TailgateLiveTests'}
BINARIES = {'ui': layout.UI_BINARY, 'helper': layout.HELPER_BINARY}
PLISTS = {layout.UI_PLIST: layout.ui_plist(), layout.HELPER_PLIST: layout.helper_plist()}


class Rejected(ValueError):
    def __init__(self):
        super().__init__('read-only helper package not confirmed')


def require(value):
    if not value:
        raise Rejected()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(value, length=64):
    require(type(value) is str and re.fullmatch('[0-9a-f]{%d}' % length, value))
    return value


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def read_file(path, limit, *, private=True):
    path = layout._path(path)
    parent = layout._open_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        if private:
            layout._metadata(fd, directory=False, private=True)
        return layout._read(fd, limit)
    finally:
        os.close(fd)


def write_file(path, data):
    # All writes occur under an exclusively created private output/work root.
    with path.open('xb') as stream:
        stream.write(data)
    path.chmod(0o600)


def command(args, *, cwd, timeout=120, accepted=(0,)):
    # No inherited SDK/Swift overrides, proxy, shell, loader or Git variables.
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(cwd),
           'TMPDIR': str(cwd) + '/', 'LANG': 'C', 'LC_ALL': 'C',
           'DEVELOPER_DIR': '/Library/Developer/CommandLineTools'}
    args = [str(x) for x in args]
    if args[:3] == ['/usr/bin/codesign', '--force', '--sign']:
        env['HOME'] = pwd.getpwuid(os.getuid()).pw_dir
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, timeout=timeout, check=False)
        require(result.returncode in accepted)
        out.seek(0); err.seek(0)
        stdout, stderr = out.read(1024 * 1024 + 1), err.read(1024 * 1024 + 1)
        require(len(stdout) <= 1024 * 1024 and len(stderr) <= 1024 * 1024)
        return result.returncode, stdout, stderr


def archive_sources(data, commit):
    files, seen, total = {}, set(), 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        require(archive.pax_headers.get('comment') == commit)
        for member in archive:
            name = member.name.rstrip('/') if member.isdir() else member.name
            parts = PurePosixPath(name).parts
            require(name and not name.startswith('/') and all(p not in ('', '.', '..') for p in name.split('/')))
            require(str(PurePosixPath(name)) == name and name not in seen and len(seen) < 20000)
            seen.add(name)
            require(member.isdir() or member.isreg())
            require(not member.pax_headers.get('linkpath') and not member.issparse() and not member.mode & 0o7000)
            total += member.size
            require(0 <= member.size <= 8 * 1024 * 1024 and total <= MAX_SOURCE)
            if not member.isreg():
                continue
            selected = name == 'Package.swift' or parts[0] == 'Sources' or (
                len(parts) >= 2 and parts[0] == 'Tests' and parts[1] in TEST_TARGETS)
            if selected:
                require(name == 'Package.swift' or (len(parts) >= 3 and name.endswith('.swift') and
                        parts[1] in (TARGETS if parts[0] == 'Sources' else TEST_TARGETS)))
                files[name] = archive.extractfile(member).read()
    require(digest(files.get('Package.swift', b'')) == PACKAGE_SHA256)
    require(all(any(n.startswith('Sources/' + target + '/') for n in files) for target in TARGETS))
    require(all(any(n.startswith('Tests/' + target + '/') for n in files) for target in TEST_TARGETS))
    require('Sources/TailgateReview/App.swift' in files and 'Sources/TailgateAuthority/ServiceMain.swift' in files)
    return files

def macho_payload(data):
    # Hash everything except the signature and fields codesign must update. Accept
    # only thin, little-endian 64-bit macOS executables from the native CLT build.
    require(len(data) >= 32)
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from('<8I', data)
    require(magic == 0xfeedfacf and cpu in (0x1000007, 0x100000c) and kind == 2 and count < 512)
    end = 32 + size
    require(end <= len(data))
    pos, commands, signature, first_content = 32, [], None, len(data)
    linkedit = None
    for _ in range(count):
        require(pos + 8 <= end)
        cmd, length = struct.unpack_from('<II', data, pos)
        require(length >= 8 and length % 8 == 0 and pos + length <= end)
        block = bytearray(data[pos:pos + length])
        if cmd == 0x1d:  # LC_CODE_SIGNATURE: excluded, never code or other linkedit data.
            require(length == 16 and signature is None)
            signature = struct.unpack_from('<II', block, 8)
        else:
            if cmd == 0x19:  # LC_SEGMENT_64
                require(length >= 72)
                nsects = struct.unpack_from('<I', block, 64)[0]
                require(length == 72 + 80 * nsects)
                if block[8:24].rstrip(b'\0') == b'__LINKEDIT':
                    require(linkedit is None)
                    linkedit = struct.unpack_from('<QQ', block, 40)
                    block[32:40] = b'\0' * 8  # vmsize
                    block[48:56] = b'\0' * 8  # filesize
                for n in range(nsects):
                    offset = struct.unpack_from('<I', block, 72 + n * 80 + 48)[0]
                    if offset:
                        first_content = min(first_content, offset)
            commands.append(bytes(block))
        pos += length
    require(pos == end and end <= first_content <= len(data) and linkedit is not None)
    require(not any(data[end:first_content]))  # only zero load-command padding
    sigstart = len(data)
    if signature:
        sigstart, sigsize = signature
        require(sigstart >= first_content and sigsize > 0 and sigstart + sigsize == len(data))
    require(linkedit[0] <= sigstart and sum(linkedit) == len(data))
    header = struct.pack('<6I', magic, cpu, subtype, kind, flags, reserved)
    # Signing can append up to 15 zero alignment bytes before a new signature.
    # Preserve length in 16-byte units: do not discard arbitrary trailing zeros.
    payload = data[first_content:sigstart]
    aligned = payload.ljust((len(payload) + 15) // 16 * 16, b'\0')
    return digest(header + b''.join(commands) + aligned)


def requirement(identifier, identity):
    require(identifier in (layout.UI_ID, layout.HELPER_ID))
    return 'identifier "' + identifier + '" and certificate leaf = H"' + pin(identity, 40) + '"'


def public_certificate(a, work):
    cert = read_file(a.certificate, 16384)
    require(digest(cert) == a.certificate_sha256 and hashlib.sha1(cert).hexdigest() == a.identity)
    # Exactly one public DER sequence, never PEM, concatenated DER or a key export.
    require(len(cert) > 4 and cert[0] == 0x30)
    length, header = cert[1], 2
    if length & 0x80:
        count = length & 0x7f
        require(0 < count <= 3 and len(cert) > 2 + count and cert[2] != 0)
        length, header = int.from_bytes(cert[2:2 + count], 'big'), 2 + count
        require(length >= 128)
    require(header + length == len(cert))
    path = work / 'public.der'
    write_file(path, cert)
    _, out, err = command(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-in', path,
                           '-noout', '-text'], cwd=work)
    text = (out + err).decode('utf-8', 'strict')
    require('Certificate:' in text and 'Code Signing' in text)
    require(not re.search(r'Apple|Developer ID|1\.2\.840\.113635', text, re.I))
    return cert


def signing_keychain():
    # Fixed dedicated existing DB; never enumerate identities, import, unlock,
    # modify ACL/search lists, read its bytes or accept a caller-selected DB.
    keychain = Path(pwd.getpwuid(os.getuid()).pw_dir) / 'Library/Keychains/Tailgate Signing.keychain-db'
    parent = layout._open_directory(keychain.parent)
    try:
        fd = os.open(keychain.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        layout._metadata(fd, directory=False)
    finally:
        os.close(fd)
    return keychain


def unsigned(app, work):
    rc, out, err = command(['/usr/bin/codesign', '--display', '--verbose=4', app],
                           cwd=work, accepted=(0, 1))
    if rc == 0:
        text = (out + err).decode('utf-8', 'strict')
        flags = re.search(r'flags=0x([0-9a-fA-F]+)', text)
        require(flags and int(flags[1], 16) & 2 and not re.search(r'^Authority=', text, re.M))


def sign_bundle(bundle, identifier, a, keychain, work):
    command(['/usr/bin/codesign', '--force', '--sign', a.identity, '--keychain', keychain,
             '--identifier', identifier, '--requirements', '=designated => ' + requirement(identifier, a.identity),
             '--options', 'runtime', '--timestamp=none', '--digest-algorithm=sha256', bundle], cwd=work)


def cdhash(bundle, work):
    _, out, err = command(['/usr/bin/codesign', '--display', '--verbose=4', bundle], cwd=work)
    matches = re.findall(r'^CDHash=([0-9a-f]{40})$', (out + err).decode('utf-8', 'strict'), re.M)
    require(len(matches) == 1)
    return matches[0]


def verify_bundle(bundle, identifier, cert, codehash, work):
    executable = 'TailgateReview' if identifier == layout.UI_ID else 'TailgateAuthority'
    for target in (bundle, bundle / 'Contents/MacOS' / executable):
        require(rotation.verify_native(target, identifier=identifier, certificate=cert,
                                       cdhash=codehash, work=work) is True)
    return True


def read_package(root, signed):
    if signed:
        return layout.read_layout(root, ui_signed=True)
    expected = set(BINARIES.values()) | set(PLISTS)
    files = layout._read_tree(root, expected)
    require(all(files[k] == v for k, v in PLISTS.items()))
    return files


def read_artifact(path, artifact_pin, receipt_pin, signed):
    path = layout._path(path)
    fd = layout._open_directory(path, private=True)
    try:
        require(set(os.listdir(fd)) == {'package', 'receipt.json'})
    finally:
        os.close(fd)
    files = read_package(path / 'package', signed)
    raw = read_file(path / 'receipt.json', layout.MAX_SMALL)
    require(layout.tree_pin(files) == artifact_pin and digest(raw) == receipt_pin)
    record = json.loads(raw)
    require(canonical(record) == raw)
    base = {'format', 'mode', 'archive_sha256', 'commit', 'package_manifest_sha256', 'toolchain',
            'unsigned_ui_sha256', 'unsigned_helper_sha256', 'ui_payload_sha256', 'helper_payload_sha256',
            'artifact_sha256'}
    extra = {'identity', 'certificate_sha256', 'ui_sha256', 'helper_sha256', 'ui_cdhash', 'helper_cdhash',
             'helper_tree_sha256', 'ui_requirement', 'helper_requirement', 'stage_sha256',
             'stage_receipt_sha256', 'helper_reused'}
    require(set(record) == (base | extra if signed else base))
    require(type(record['format']) is int and record['format'] == 1)
    require(record['mode'] == ('signed-readonly-helper' if signed else 'staged-readonly-helper'))
    require(record['package_manifest_sha256'] == PACKAGE_SHA256 and record['artifact_sha256'] == artifact_pin)
    require(re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', record['commit']))
    require(type(record['toolchain']) is str and 0 < len(record['toolchain']) < 4096)
    for k in ('archive_sha256', 'unsigned_ui_sha256', 'unsigned_helper_sha256', 'ui_payload_sha256', 'helper_payload_sha256'):
        pin(record[k])
    for role, name in BINARIES.items():
        require(macho_payload(files[name]) == record[role + '_payload_sha256'])
        require(digest(files[name]) == record[(role if signed else 'unsigned_' + role) + '_sha256'])
    if signed:
        for k in ('certificate_sha256', 'helper_tree_sha256', 'stage_sha256', 'stage_receipt_sha256'):
            pin(record[k])
        pin(record['identity'], 40); pin(record['ui_cdhash'], 40); pin(record['helper_cdhash'], 40)
        require(type(record['helper_reused']) is bool)
        require(record['helper_tree_sha256'] == layout.tree_pin(layout._helper_subset(files)))
        require(record['ui_requirement'] == requirement(layout.UI_ID, record['identity']))
        require(record['helper_requirement'] == requirement(layout.HELPER_ID, record['identity']))
    return files, record


def verify_package(root, files, record, cert, work):
    checked = layout.verify_signed_layout(
        root, helper_tree_sha256=record['helper_tree_sha256'],
        verify_ui_signature=lambda p: verify_bundle(p, layout.UI_ID, cert, record['ui_cdhash'], work),
        verify_helper_signature=lambda p: verify_bundle(p, layout.HELPER_ID, cert, record['helper_cdhash'], work))
    require(checked == files)


def publish(output, files, record, signed):
    record = dict(record, artifact_sha256=layout.tree_pin(files))
    raw = canonical(record)
    os.mkdir(output, 0o700)
    layout._write_tree(output / 'package', files)
    write_file(output / 'receipt.json', raw)
    require(read_artifact(output, record['artifact_sha256'], digest(raw), signed) == (files, record))
    return {'format': 1, 'status': record['mode'], 'artifact_sha256': record['artifact_sha256'],
            'receipt_sha256': digest(raw), 'installed': False}


def stage(a):
    archive = read_file(a.archive, MAX_SOURCE)
    require(digest(archive) == a.archive_sha256)
    sources = archive_sources(archive, a.commit)
    output = Path(a.output)
    with tempfile.TemporaryDirectory(prefix='.readonly-build-', dir=output.parent) as directory:
        work = Path(directory)
        source, scratch = work / 'source', work / 'scratch'
        source.mkdir(mode=0o700)
        for name, data in sources.items():
            path = source / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_file(path, data)
        _, version, _ = command(['/usr/bin/swift', '--version'], cwd=work)
        _, sdk, _ = command(['/usr/bin/xcrun', '--show-sdk-version'], cwd=work)
        toolchain = version.decode('utf-8', 'strict').strip() + '\nSDK ' + sdk.decode('utf-8', 'strict').strip()
        build = ['/usr/bin/swift', 'build', '--disable-automatic-resolution', '--scratch-path', scratch,
                 '-c', 'release']
        # SwiftPM release otherwise emits N_OSO debug maps containing object paths
        # and mtimes. Disable debug output; normalize Swift #file paths as well.
        # SDK and native architecture still matter; no cross-toolchain guarantee.
        mapped = ['-Xswiftc', '-gnone',
                  '-Xswiftc', '-debug-prefix-map', '-Xswiftc', str(work) + '=/tailgate',
                  '-Xswiftc', '-file-prefix-map', '-Xswiftc', str(work) + '=/tailgate',
                  '-Xswiftc', '-file-compilation-dir', '-Xswiftc', '/tailgate/source']
        for role, product in (('ui', 'TailgateReview'), ('helper', 'TailgateAuthority')):
            command(build + mapped + ['--product', product], cwd=source, timeout=900)
        _, out, _ = command(build + ['--show-bin-path'], cwd=source)
        binary_dir = Path(out.decode('utf-8', 'strict').strip())
        require(binary_dir.is_absolute() and scratch in binary_dir.parents)
        binary_dir = binary_dir.resolve()
        require(scratch in binary_dir.parents)
        files = dict(PLISTS)
        for role, product in (('ui', 'TailgateReview'), ('helper', 'TailgateAuthority')):
            files[BINARIES[role]] = read_file(binary_dir / product, layout.MAX_BINARY, private=False)
        record = {'format': 1, 'mode': 'staged-readonly-helper', 'archive_sha256': a.archive_sha256,
                  'commit': a.commit, 'package_manifest_sha256': PACKAGE_SHA256, 'toolchain': toolchain}
        for role, name in BINARIES.items():
            record['unsigned_' + role + '_sha256'] = digest(files[name])
            record[role + '_payload_sha256'] = macho_payload(files[name])
        return publish(output, files, record, False)


def sign_or_verify(a):
    artifact = Path(a.artifact)
    files, record = read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, a.verify)
    parent = Path(a.output).parent if a.sign else artifact.parent
    with tempfile.TemporaryDirectory(prefix='.readonly-sign-', dir=parent) as directory:
        work = Path(directory)
        cert = public_certificate(a, work)
        if a.verify:
            require(record['identity'] == a.identity and record['certificate_sha256'] == a.certificate_sha256)
            verify_package(artifact / 'package', files, record, cert, work)
            require(read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, True) == (files, record))
            return {'format': 1, 'status': 'verified-readonly-helper', 'artifact_sha256': a.artifact_sha256,
                    'receipt_sha256': a.receipt_sha256, 'installed': False}
        raw = work / 'unsigned'
        layout._write_tree(raw, files)
        keychain = signing_keychain()
        unsigned(raw / layout.APP, work)
        unsigned(raw / layout.HELPER_ROOT, work)
        helper = Path(a.reuse_helper) if a.reuse_helper else raw / layout.HELPER_ROOT
        if a.reuse_helper:
            require(helper.name == layout.HELPER_NAME)
            helper_files = layout._helper_files(helper)
            require(layout.tree_pin(helper_files) == a.helper_tree_sha256)
            require(macho_payload(helper_files['Contents/MacOS/TailgateAuthority']) == record['helper_payload_sha256'])
            helper_cdhash = a.helper_cdhash
            verify_bundle(helper, layout.HELPER_ID, cert, helper_cdhash, work)
        else:
            # Sign the bundle (NOT Contents/MacOS binary) so Info.plist participates.
            sign_bundle(helper, layout.HELPER_ID, a, keychain, work)
            helper_files = layout._helper_files(helper)
            require(macho_payload(helper_files['Contents/MacOS/TailgateAuthority']) == record['helper_payload_sha256'])
            helper_cdhash = cdhash(helper, work)
            verify_bundle(helper, layout.HELPER_ID, cert, helper_cdhash, work)
        helper_pin = layout.tree_pin(helper_files)
        product = work / 'package'
        layout.stage_new_ui(
            product, ui_binary=raw / layout.UI_BINARY, ui_sha256=record['unsigned_ui_sha256'],
            helper_bundle=helper, helper_tree_sha256=helper_pin,
            verify_helper_signature=lambda p: verify_bundle(p, layout.HELPER_ID, cert, helper_cdhash, work))
        sign_bundle(product / layout.APP, layout.UI_ID, a, keychain, work)
        signed = layout.read_layout(product, ui_signed=True)
        require(layout._helper_subset(signed) == helper_files)
        require(all(signed[k] == v for k, v in PLISTS.items()))
        for role, name in BINARIES.items():
            require(macho_payload(signed[name]) == record[role + '_payload_sha256'])
        record.update(mode='signed-readonly-helper', identity=a.identity, certificate_sha256=a.certificate_sha256,
                      ui_sha256=digest(signed[layout.UI_BINARY]), helper_sha256=digest(signed[layout.HELPER_BINARY]),
                      ui_cdhash=cdhash(product / layout.APP, work), helper_cdhash=helper_cdhash,
                      helper_tree_sha256=helper_pin, ui_requirement=requirement(layout.UI_ID, a.identity),
                      helper_requirement=requirement(layout.HELPER_ID, a.identity),
                      stage_sha256=a.artifact_sha256, stage_receipt_sha256=a.receipt_sha256,
                      helper_reused=bool(a.reuse_helper))
        verify_package(product, signed, record, cert, work)
        require(read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, False)[0] == files)
        require(layout._helper_files(helper) == helper_files)
        result = publish(Path(a.output), signed, record, True)
        # Verify the actual published bytes too, not just temporary signing paths.
        verify_package(Path(a.output) / 'package', signed, record, cert, work)
        return result


def invocation(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ('stage', 'sign', 'verify'):
        mode.add_argument('--' + name, action='store_true')
    for name in ('archive', 'archive-sha256', 'commit', 'artifact', 'artifact-sha256', 'receipt-sha256',
                 'certificate', 'certificate-sha256', 'identity', 'output', 'reuse-helper',
                 'helper-tree-sha256', 'helper-cdhash'):
        parser.add_argument('--' + name)
    a = parser.parse_args(argv)
    # Ordinary caller check occurs before opening even public inputs.
    require(os.getuid() != 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    require(not any(k in os.environ for k in ('SUDO_USER', 'SUDO_UID', 'SUDO_COMMAND')))
    source = (a.archive, a.archive_sha256, a.commit)
    artifact = (a.artifact, a.artifact_sha256, a.receipt_sha256)
    signer = (a.certificate, a.certificate_sha256, a.identity)
    reuse = (a.reuse_helper, a.helper_tree_sha256, a.helper_cdhash)
    if a.stage:
        require(all(source) and not any(artifact + signer + reuse) and a.output)
        pin(a.archive_sha256)
        require(re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', a.commit))
    else:
        require(not any(source) and all(artifact + signer) and bool(a.output) == a.sign)
        pin(a.artifact_sha256); pin(a.receipt_sha256); pin(a.certificate_sha256); pin(a.identity, 40)
        require(not any(reuse) or (a.sign and all(reuse)))
        if a.reuse_helper:
            pin(a.helper_tree_sha256); pin(a.helper_cdhash, 40)
    if a.output:
        output = layout._path(a.output)
        fd = layout._open_directory(output.parent, private=True)
        os.close(fd)
        require(not os.path.lexists(output))
        for input_root in (a.artifact, a.reuse_helper):
            if input_root:
                input_root = layout._path(input_root)
                require(output != input_root and input_root not in output.parents
                        and output not in input_root.parents)
    return a


def main(argv):
    a = invocation(argv)
    require(sys.platform == 'darwin')
    return stage(a) if a.stage else sign_or_verify(a)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        result = main(sys.argv[1:])
    except (Exception, KeyboardInterrupt):
        result = {'format': 1, 'status': 'rejected', 'installed': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    raise SystemExit(3 if result['status'] == 'rejected' else 0)
