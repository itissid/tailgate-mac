#!/usr/bin/python3
"""Offline packaging for a REVIEWED LIVE-CAPABLE, UNADMITTED local pilot.

Run with /usr/bin/python3 -I -B. --stage accepts only an independently pinned
Git archive/commit and the frozen dependency-free package manifest. --sign signs
a NEW helper and UI; --verify checks actual bytes AND native signatures for both.
No helper reuse, installer, launch, migration, authorization or force override.
The mode describes the reviewed build's intended capability, NOT proof of source
semantics, legacy handoff, write admission or Touch ID. Review source separately.

Outputs are NEW private directories: package/TailgateLocalReview.app + receipt.json.
Retain artifact_sha256 AND receipt_sha256 independently. This format is deliberately
incompatible with signed-readonly-helper and the existing read-only installers.
The bundle IDs/layout are shared build primitives, NOT permission to overwrite the
working b52025e install. A separate deployment review must decide exclusive target,
quiescence, fresh private setup consent and legacy/write admission. A helper CDHash
change requires fresh entry; this tool never reads/migrates old Keychain records.
No arbitrary signing-keychain CLI: production signing uses Tailgate Signing only.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Reuse byte readers, archive allowlist, Mach-O payload comparison and strict native
# signature verification, NOT old stage/sign/receipt admission or installer APIs.
base = _load('reviewed_local_primitives', 'package-readonly-helper.py')
layout = base.layout
PROFILE = 'reviewed-live-capable-unadmitted'
STAGED = 'staged-reviewed-local'
SIGNED = 'signed-reviewed-local'
BASE_FIELDS = frozenset(('format', 'mode', 'capability_profile', 'archive_sha256',
    'commit', 'package_manifest_sha256', 'toolchain', 'unsigned_ui_sha256',
    'unsigned_helper_sha256', 'ui_payload_sha256', 'helper_payload_sha256', 'artifact_sha256'))
SIGNED_FIELDS = BASE_FIELDS | frozenset(('identity', 'certificate_sha256', 'ui_sha256',
    'helper_sha256', 'ui_cdhash', 'helper_cdhash', 'helper_tree_sha256', 'ui_requirement',
    'helper_requirement', 'stage_sha256', 'stage_receipt_sha256'))


class Rejected(ValueError):
    def __init__(self):
        super().__init__('reviewed local package not confirmed')


def require(value):
    if not value:
        raise Rejected()


def read_artifact(path, artifact_pin, receipt_pin, signed):
    base.pin(artifact_pin); base.pin(receipt_pin)
    path = layout._path(path)
    fd = layout._open_directory(path, private=True)
    try:
        require(set(os.listdir(fd)) == {'package', 'receipt.json'})
    finally:
        os.close(fd)
    files = base.read_package(path / 'package', signed)
    raw = base.read_file(path / 'receipt.json', layout.MAX_SMALL)
    require(layout.tree_pin(files) == artifact_pin and base.digest(raw) == receipt_pin)
    record = json.loads(raw)
    require(base.canonical(record) == raw and type(record) is dict)
    require(set(record) == (SIGNED_FIELDS if signed else BASE_FIELDS))
    require(type(record['format']) is int and record['format'] == 2)
    require(record['mode'] == (SIGNED if signed else STAGED) and record['capability_profile'] == PROFILE)
    require(record['package_manifest_sha256'] == base.PACKAGE_SHA256 and record['artifact_sha256'] == artifact_pin)
    base.pin(record['commit'], 40)
    require(type(record['toolchain']) is str and 0 < len(record['toolchain']) < 4096)
    for name in record:
        if name.endswith('_sha256'):
            base.pin(record[name])
    for role, name in base.BINARIES.items():
        require(base.macho_payload(files[name]) == record[role + '_payload_sha256'])
        require(base.digest(files[name]) == record[(role if signed else 'unsigned_' + role) + '_sha256'])
    if signed:
        for name in ('identity', 'ui_cdhash', 'helper_cdhash'):
            base.pin(record[name], 40)
        require(record['helper_tree_sha256'] == layout.tree_pin(layout._helper_subset(files)))
        for role, identifier in (('ui', layout.UI_ID), ('helper', layout.HELPER_ID)):
            require(record[role + '_requirement'] == base.requirement(identifier, record['identity']))
    return files, record


def publish(output, files, record, signed):
    record = dict(record, artifact_sha256=layout.tree_pin(files))
    raw = base.canonical(record)
    os.mkdir(output, 0o700)
    layout._write_tree(output / 'package', files)
    base.write_file(output / 'receipt.json', raw)
    require(read_artifact(output, record['artifact_sha256'], base.digest(raw), signed) == (files, record))
    return {'format': 2, 'status': record['mode'], 'artifact_sha256': record['artifact_sha256'],
            'receipt_sha256': base.digest(raw), 'installed': False, 'write_admission': False}


def stage(a):
    archive = base.read_file(a.archive, base.MAX_SOURCE)
    require(base.digest(archive) == a.archive_sha256)
    sources = base.archive_sources(archive, a.commit)
    output = Path(a.output)
    with tempfile.TemporaryDirectory(prefix='.reviewed-build-', dir=output.parent) as directory:
        work = Path(directory)
        source, scratch = work / 'source', work / 'scratch'
        source.mkdir(mode=0o700)
        for name, data in sources.items():
            path = source / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            base.write_file(path, data)
        _, version, _ = base.command(['/usr/bin/swift', '--version'], cwd=work)
        _, sdk, _ = base.command(['/usr/bin/xcrun', '--show-sdk-version'], cwd=work)
        toolchain = version.decode('utf-8', 'strict').strip() + '\nSDK ' + sdk.decode('utf-8', 'strict').strip()
        build = ['/usr/bin/swift', 'build', '--disable-automatic-resolution', '--scratch-path', scratch,
                 '-c', 'release']
        mapped = ['-Xswiftc', '-gnone', '-Xswiftc', '-debug-prefix-map', '-Xswiftc', str(work) + '=/tailgate',
                  '-Xswiftc', '-file-prefix-map', '-Xswiftc', str(work) + '=/tailgate',
                  '-Xswiftc', '-file-compilation-dir', '-Xswiftc', '/tailgate/source']
        for product in ('TailgateReview', 'TailgateAuthority'):
            base.command(build + mapped + ['--product', product], cwd=source, timeout=900)
        _, out, _ = base.command(build + ['--show-bin-path'], cwd=source)
        binary_dir = Path(out.decode('utf-8', 'strict').strip())
        require(binary_dir.is_absolute() and scratch in binary_dir.parents)
        binary_dir = binary_dir.resolve()
        require(scratch in binary_dir.parents)
        files = dict(base.PLISTS)
        for role, product in (('ui', 'TailgateReview'), ('helper', 'TailgateAuthority')):
            files[base.BINARIES[role]] = base.read_file(binary_dir / product, layout.MAX_BINARY, private=False)
        record = {'format': 2, 'mode': STAGED, 'capability_profile': PROFILE,
                  'archive_sha256': a.archive_sha256, 'commit': a.commit,
                  'package_manifest_sha256': base.PACKAGE_SHA256, 'toolchain': toolchain}
        for role, name in base.BINARIES.items():
            record['unsigned_' + role + '_sha256'] = base.digest(files[name])
            record[role + '_payload_sha256'] = base.macho_payload(files[name])
        return publish(output, files, record, False)


def sign_or_verify(a):
    artifact = Path(a.artifact)
    files, record = read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, a.verify)
    parent = Path(a.output).parent if a.sign else artifact.parent
    with tempfile.TemporaryDirectory(prefix='.reviewed-sign-', dir=parent) as directory:
        work = Path(directory)
        cert = base.public_certificate(a, work)
        if a.verify:
            require(record['identity'] == a.identity and record['certificate_sha256'] == a.certificate_sha256)
            base.verify_package(artifact / 'package', files, record, cert, work)
            require(read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, True) == (files, record))
            return {'format': 2, 'status': 'verified-reviewed-local', 'artifact_sha256': a.artifact_sha256,
                    'receipt_sha256': a.receipt_sha256, 'installed': False, 'write_admission': False}
        product = work / 'package'
        layout._write_tree(product, files)
        keychain = base.signing_keychain()
        helper = product / layout.HELPER_ROOT
        base.unsigned(helper, work)
        base.unsigned(product / layout.APP, work)
        base.sign_bundle(helper, layout.HELPER_ID, a, keychain, work)
        helper_files = layout._helper_files(helper)
        helper_cdhash = base.cdhash(helper, work)
        base.verify_bundle(helper, layout.HELPER_ID, cert, helper_cdhash, work)
        require(base.macho_payload(helper_files['Contents/MacOS/TailgateAuthority']) == record['helper_payload_sha256'])
        base.sign_bundle(product / layout.APP, layout.UI_ID, a, keychain, work)
        signed = layout.read_layout(product, ui_signed=True)
        require(layout._helper_subset(signed) == helper_files)
        require(all(signed[k] == v for k, v in base.PLISTS.items()))
        for role, name in base.BINARIES.items():
            require(base.macho_payload(signed[name]) == record[role + '_payload_sha256'])
        record.update(mode=SIGNED, identity=a.identity, certificate_sha256=a.certificate_sha256,
            ui_sha256=base.digest(signed[layout.UI_BINARY]), helper_sha256=base.digest(signed[layout.HELPER_BINARY]),
            ui_cdhash=base.cdhash(product / layout.APP, work), helper_cdhash=helper_cdhash,
            helper_tree_sha256=layout.tree_pin(layout._helper_subset(signed)),
            ui_requirement=base.requirement(layout.UI_ID, a.identity),
            helper_requirement=base.requirement(layout.HELPER_ID, a.identity),
            stage_sha256=a.artifact_sha256, stage_receipt_sha256=a.receipt_sha256)
        base.verify_package(product, signed, record, cert, work)
        require(read_artifact(artifact, a.artifact_sha256, a.receipt_sha256, False)[0] == files)
        record['artifact_sha256'] = layout.tree_pin(signed)
        result = publish(Path(a.output), signed, record, True)
        base.verify_package(Path(a.output) / 'package', signed, record, cert, work)
        require(read_artifact(Path(a.output), result['artifact_sha256'], result['receipt_sha256'], True) == (signed, record))
        return result


def invocation(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ('stage', 'sign', 'verify'):
        mode.add_argument('--' + name, action='store_true')
    for name in ('archive', 'archive-sha256', 'commit', 'artifact', 'artifact-sha256', 'receipt-sha256',
                 'certificate', 'certificate-sha256', 'identity', 'output'):
        parser.add_argument('--' + name)
    a = parser.parse_args(argv)
    require(os.getuid() != 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    require(not any(k in os.environ for k in ('SUDO_USER', 'SUDO_UID', 'SUDO_COMMAND')))
    source = (a.archive, a.archive_sha256, a.commit)
    artifact = (a.artifact, a.artifact_sha256, a.receipt_sha256)
    signer = (a.certificate, a.certificate_sha256, a.identity)
    if a.stage:
        require(all(source) and not any(artifact + signer) and a.output)
        base.pin(a.archive_sha256); base.pin(a.commit, 40)
    else:
        require(not any(source) and all(artifact + signer) and bool(a.output) == a.sign)
        base.pin(a.artifact_sha256); base.pin(a.receipt_sha256)
        base.pin(a.certificate_sha256); base.pin(a.identity, 40)
    if a.output:
        output = layout._path(a.output)
        fd = layout._open_directory(output.parent, private=True)
        os.close(fd)
        require(not os.path.lexists(output))
        if a.artifact:
            input_root = layout._path(a.artifact)
            require(output != input_root and input_root not in output.parents and output not in input_root.parents)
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
        result = {'format': 2, 'status': 'rejected', 'installed': False, 'write_admission': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    raise SystemExit(3 if result['status'] == 'rejected' else 0)
