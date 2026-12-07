#!/usr/bin/python3
"""One-off e4faa53 initial READ-ONLY split -> reviewed joined-session correction.

Never signs, launches, opens Keychain, probes old setup/journals, or grants writes.
Normal helper rotation is unchanged. No force/repair/fallback/arbitrary predecessor.
Only the exact independently retained e4faa53 build receipt and initial READY
manifest are accepted. Public source commit/namespace constants are not operator
pins: all certificate, signed-build and receipt pins remain PRIVATE CLI inputs.

--artifact is the complete signed target .app. --source-receipt is the ORIGINAL
signed packager receipt, with its independently retained SHA256 (not discovered
from the installed app). --target-receipt is the reviewed target build receipt.
--approval is separate canonical operator-review JSON, exact APPROVAL_FIELDS
below; its independently supplied SHA256 binds both build receipts, the original
canonical manifest, fixed namespaces and reviewed target commit. These receipts
attest reviewed source/build provenance; hashes/mode strings alone cannot prove
read-only behavior or a binary's storage namespace. Review target source and its
build provenance before approving. This tool checks the exact approved bytes.

The target MUST use TARGET_NAMESPACE exclusively, with no old-namespace read,
lookup, export, repair or fallback. Existing setup stays untouched and unavailable
to this release: the operator explicitly accepts PRIVATE fresh credential entry.
READY is identity/liveness only, never write admission or resolved legacy history.

CLI (all pin values from independent PRIVATE operator review):
  python3 Scripts/correct-e4faa53-reader-session.py \
    --artifact "$APP" --artifact-sha256 "$APP_TREE_SHA256" \
    --source-receipt "$ORIGINAL_BUILD_RECEIPT" --source-receipt-sha256 "$ORIGINAL_RECEIPT_SHA256" \
    --target-receipt "$NEW_BUILD_RECEIPT" --reviewed-target-commit "$NEW_COMMIT" \
    --approval "$PRIVATE_APPROVAL" --approval-sha256 "$APPROVAL_SHA256" \
    --certificate "$PUBLIC_DER" --certificate-sha256 "$DER_SHA256" \
    --accept-fresh-reader-entry --quiescent

Stop here if the operator has an open form; NEVER close it or transfer its fields.
Real process discovery for BOTH roles precedes destination mutation and is repeated
through cutover. Cooperative locks cannot prevent malicious same-UID mutation or
all concurrent launches. Interrupted deployment retains locks/BLOCKED/recovery;
no automatic rollback, cleanup, retry or lock removal is supported.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile

# Reuse reviewed filesystem/native verification, quiescence, durable staging and
# atomic manifest primitives, NOT the unchanged-helper rotation admission API.
import importlib.util


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = _load('session_correction_install', 'install-readonly-helper.py')
package = _load('session_correction_package', 'package-readonly-helper.py')
layout, manifest = base.layout, base.manifest
SOURCE_COMMIT = 'e4faa535bb2b1389bd060bd13f13b90c0d6ae832'
SOURCE_NAMESPACE = 'dev.tailgate.local-review.authority.v1'
TARGET_NAMESPACE = 'dev.tailgate.local-review.authority.session.v2'
SETUP_ACCOUNT = 'reader-setup-v1'
INTENT = 'correct-e4faa53-readonly-session'
APPROVAL_FIELDS = frozenset(('format', 'intent', 'source_commit', 'target_commit',
    'source_receipt_sha256', 'target_receipt_sha256', 'source_manifest_sha256',
    'certificate_sha256', 'source_namespace', 'target_namespace', 'setup_account', 'fresh_entry_required'))
BUILD_FIELDS = frozenset(('format', 'mode', 'archive_sha256', 'commit', 'package_manifest_sha256',
    'toolchain', 'unsigned_ui_sha256', 'unsigned_helper_sha256', 'ui_payload_sha256',
    'helper_payload_sha256', 'artifact_sha256', 'identity', 'certificate_sha256',
    'ui_sha256', 'helper_sha256', 'ui_cdhash', 'helper_cdhash', 'helper_tree_sha256',
    'ui_requirement', 'helper_requirement', 'stage_sha256', 'stage_receipt_sha256', 'helper_reused'))
# Frozen historical shape, not "accept old or new" in the general layout reader.
OLD_HELPER_INFO = {
    'CFBundleIdentifier': 'dev.tailgate.local-review.authority',
    'CFBundleExecutable': 'TailgateAuthority', 'CFBundlePackageType': 'XPC!',
    'CFBundleVersion': '1', 'LSMinimumSystemVersion': '13.0',
    'XPCService': {'RunLoopType': 'NSRunLoop', 'ServiceType': 'Application'},
}


def require(value):
    if not value:
        raise base.InstallRejected()


def _json(path, expected_hash):
    data = base.read_public(path, 16384)
    base.rotation._hex(expected_hash, 64)
    require(layout.digest(data) == expected_hash)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    value = json.loads(data.decode('ascii'), object_pairs_hook=unique)
    require(type(value) is dict and base.canonical(value) == data)
    return value, data


def _build(path, sha256):
    record, data = _json(path, sha256)
    require(set(record) == BUILD_FIELDS and type(record['format']) is int and record['format'] == 1
            and record['mode'] == 'signed-readonly-helper' and type(record['helper_reused']) is bool)
    base.rotation._hex(record['commit'], 40)
    for name in BUILD_FIELDS:
        if name.endswith('sha256') or name in ('identity', 'ui_cdhash', 'helper_cdhash'):
            base.rotation._hex(record[name], 40 if name in ('identity', 'ui_cdhash', 'helper_cdhash') else 64)
    require(record['package_manifest_sha256'] == package.PACKAGE_SHA256
            and type(record['toolchain']) is str and 0 < len(record['toolchain']) < 4096)
    require(record['ui_requirement'] == package.requirement(layout.UI_ID, record['identity'])
            and record['helper_requirement'] == package.requirement(layout.HELPER_ID, record['identity']))
    return record, data


def _app(app, *, joined):
    relative = {name[len(layout.APP) + 1:] for name in layout._members(True)}
    files = {layout.APP + '/' + k: v for k, v in layout._read_tree(app, relative).items()}
    info = dict(OLD_HELPER_INFO, XPCService=dict(OLD_HELPER_INFO['XPCService']))
    if joined:
        info['XPCService']['JoinExistingSession'] = True
    require(files[layout.UI_PLIST] == layout.ui_plist()
            and files[layout.HELPER_PLIST] == layout.plistlib.dumps(info, sort_keys=True))
    return files


def _pins(files, record):
    require(layout.tree_pin(files) == record['artifact_sha256']
            and layout.tree_pin(layout._helper_subset(files)) == record['helper_tree_sha256'])
    for role, binary in package.BINARIES.items():
        require(layout.digest(files[binary]) == record[role + '_sha256']
                and package.macho_payload(files[binary]) == record[role + '_payload_sha256'])


def _inputs(args):
    require(args.accept_fresh_reader_entry is True and args.quiescent is True)
    review, review_bytes = _json(args.approval, args.approval_sha256)
    require(set(review) == APPROVAL_FIELDS and type(review['format']) is int and review['format'] == 1
            and review['intent'] == INTENT and review['source_commit'] == SOURCE_COMMIT
            and review['source_namespace'] == SOURCE_NAMESPACE and review['target_namespace'] == TARGET_NAMESPACE
            and review['setup_account'] == SETUP_ACCOUNT and review['fresh_entry_required'] is True)
    old, old_bytes = _build(args.source_receipt, args.source_receipt_sha256)
    new, new_bytes = _build(args.target_receipt, review['target_receipt_sha256'])
    require(review['source_receipt_sha256'] == args.source_receipt_sha256
            and old['commit'] == SOURCE_COMMIT and new['commit'] == review['target_commit'] == args.reviewed_target_commit
            and new['commit'] != SOURCE_COMMIT and new['helper_reused'] is False)
    require(old['certificate_sha256'] == new['certificate_sha256'] == review['certificate_sha256'] == args.certificate_sha256
            and old['identity'] == new['identity'])
    require(new['artifact_sha256'] == args.artifact_sha256 and all(new[k] != old[k] for k in
            ('artifact_sha256', 'ui_cdhash', 'helper_cdhash', 'helper_sha256', 'helper_tree_sha256', 'helper_payload_sha256')))
    expected = dict(manifest.initial(ui_cdhash=old['ui_cdhash'], certificate_sha256=old['certificate_sha256'],
        helper_sha256=old['helper_sha256'], helper_cdhash=old['helper_cdhash']), state='ready')
    require(layout.digest(manifest.canonical(expected)) == review['source_manifest_sha256'])
    certificate = base.read_public(args.certificate, 16384)
    require(layout.digest(certificate) == args.certificate_sha256
            and base.hashlib.sha1(certificate).hexdigest() == old['identity'])
    return old, new, expected, certificate, (old_bytes, new_bytes, review_bytes)


def install(args):
    previous = os.umask(0o077)
    try:
        base.legacy.package.ordinary_caller()
        require(base.sys.platform == 'darwin' and os.stat('/dev/console').st_uid == os.getuid())
        old, new, expected, certificate, receipts = _inputs(args)
        artifact = layout._path(args.artifact)
        files = _app(artifact, joined=True)
        _pins(files, new)
        with tempfile.TemporaryDirectory(prefix='.session-correction-preflight-', dir=artifact.parent) as work:
            require(base.quiescent(work) is True)  # No mutation while either role runs.
            selected = Path(work) / 'selected'
            layout._write_tree(selected, files)
            base.verify_app(selected / layout.APP, new, certificate, work, split=True)
            require(_app(selected / layout.APP, joined=True) == files and _app(artifact, joined=True) == files)
        return _deploy(args, old, new, expected, certificate, receipts, files)
    finally:
        os.umask(previous)


def _deploy(args, old, new, expected, certificate, receipts, files):
    # Internal scratch-test seam only. No CLI target-home/path override.
    account = layout._path(base.legacy.home())
    active, pins = account / 'Applications', account / 'Library/Application Support/TailgateLocal'
    app, artifact = active / base.APP_NAME, layout._path(args.artifact)
    require(all(artifact != p and artifact not in p.parents and p not in artifact.parents for p in (active, pins)))
    fds, recovery = [], None
    try:
        def keep(fd):
            fds.append(fd)
            return fd
        parent, pin_parent = keep(layout._open_directory(active)), keep(manifest._parent(pins))
        require(os.fstat(parent).st_uid == os.getuid() and os.fstat(parent).st_dev == os.fstat(pin_parent).st_dev)
        def original_manifest(transaction_fd=None):
            value = manifest.read_ready(pins) if transaction_fd is None else manifest._read(transaction_fd)
            require(value == expected
                    and base.read_public(pins / manifest.MANIFEST_NAME, 4096) == manifest.canonical(expected)
                    and not manifest._present(pin_parent, base.PIN_NAME))
        # Deny repeat invocation/other predecessor before acquiring a new lock.
        require(not manifest._present(pin_parent, base.INSTALL_LOCK))
        original_manifest()
        require(base.quiescent(active) is True)
        os.mkdir(base.INSTALL_LOCK, 0o700, dir_fd=pin_parent); os.fsync(pin_parent)
        original_manifest()
        previous = _app(app, joined=False); _pins(previous, old)
        recovery_name = '.e4faa53-session-recovery-' + base.secrets.token_hex(16)
        os.mkdir(recovery_name, 0o700, dir_fd=parent); os.fsync(parent)
        recovery = active / recovery_name
        recovery_fd = keep(layout._open_directory(recovery, private=True))
        base.verify_app(app, old, certificate, recovery, split=True)
        selected = recovery / 'selected'
        layout._write_tree(selected, files)
        base.verify_app(selected / layout.APP, new, certificate, recovery, split=True)
        require(_app(selected / layout.APP, joined=True) == files and _app(artifact, joined=True) == files)
        for name, data in zip(('source-receipt.json', 'target-receipt.json', 'approval.json'), receipts):
            base.legacy.package.write_file(recovery / name, data)
        base.legacy.package.write_file(recovery / 'previous-manifest.json', manifest.canonical(expected))
        base._sync_tree(recovery)
        blocked = manifest.validate(dict(expected, state='blocked', generation='00000000000000000002',
            previous_ui_cdhash=expected['ui_cdhash'], ui_cdhash=new['ui_cdhash'],
            helper_sha256=new['helper_sha256'], helper_cdhash=new['helper_cdhash']))
        # Deliberately private, version-specific use of atomic publication. Do not
        # add a generic helper-replacement permit to manifest/rotation libraries.
        def block(fd):
            original_manifest(fd)
            require(_app(app, joined=False) == previous and base.quiescent(recovery) is True)
            base.verify_app(app, old, certificate, recovery, split=True)
            require(_app(app, joined=False) == previous and base.quiescent(recovery) is True)
            manifest._publish(fd, blocked, replacing=True)
        manifest._transaction(pins, block)
        require(manifest._read(pin_parent) == blocked and _app(app, joined=False) == previous
                and base.quiescent(recovery) is True)
        base.rotation._exclusive(parent, base.APP_NAME, recovery_fd, 'previous.app')
        os.fsync(parent); os.fsync(recovery_fd)
        require(base.quiescent(recovery) is True)
        selected_fd = keep(layout._open_directory(selected, private=True))
        base.rotation._exclusive(selected_fd, layout.APP, parent, base.APP_NAME)
        os.fsync(selected_fd); os.fsync(parent)
        def final_verify(value):
            require(value == blocked and _app(app, joined=True) == files
                    and _app(artifact, joined=True) == files and _app(recovery / 'previous.app', joined=False) == previous
                    and base.read_public(recovery / 'previous-manifest.json', 4096) == manifest.canonical(expected)
                    and not manifest._present(pin_parent, base.PIN_NAME))
            base.verify_app(app, new, certificate, recovery, split=True)
            require(_app(app, joined=True) == files)
            return True
        ready = manifest.finish(pins, blocked, artifacts_verified=final_verify, quiescent=lambda: base.quiescent(recovery))
        require(manifest.read_ready(pins) == ready and base.quiescent(recovery) is True)
        os.rmdir(base.INSTALL_LOCK, dir_fd=pin_parent)
        try:
            os.fsync(pin_parent)
        except BaseException:
            os.mkdir(base.INSTALL_LOCK, 0o700, dir_fd=pin_parent); os.fsync(pin_parent)
            raise
        return {'format': 1, 'status': INTENT, 'installed': True, 'recovery_directory': str(recovery)}
    except BaseException:
        raise base.InstallRejected(recovery) from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def invocation(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('artifact', 'artifact-sha256', 'source-receipt', 'source-receipt-sha256', 'target-receipt',
                 'reviewed-target-commit', 'approval', 'approval-sha256', 'certificate', 'certificate-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--accept-fresh-reader-entry', action='store_true', required=True)
    parser.add_argument('--quiescent', action='store_true', required=True)
    return parser.parse_args(argv)


if __name__ == '__main__':
    import sys
    try:
        result = install(invocation(sys.argv[1:]))
    except base.InstallRejected as error:
        result = {'format': 1, 'status': 'rejected', 'installed': False}
        if error.recovery is not None:
            result.update(recovery_directory=error.recovery, recovery_required=True)
    except (Exception, KeyboardInterrupt):
        result = {'format': 1, 'status': 'rejected', 'installed': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    raise SystemExit(0 if result['status'] == INTENT else 3)
