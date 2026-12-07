#!/usr/bin/python3
"""Operator-only, pinned legacy -> first READ-ONLY helper installation.

No signing, launch, Keychain, journal, network, repair, rollback or write admission.
The review receipt is external operator approval of a fixed commit's READ-ONLY
release, NOT self-issued bundle metadata. Its SHA256 and commit must be retained
independently. Reviewing that release's behavior/provenance is an operator duty;
this tool verifies the exact reviewed signed bytes, not source-to-binary provenance.

Artifact: complete signed .app, closed package-helper-layout files. Tree SHA256 is
package-helper-layout.tree_pin(files), including its canonical APP prefix (not a
raw directory/zip checksum). Receipt is canonical JSON plus newline, exact fields
in RECEIPT_FIELDS below, format=1, intent="first-helper-read-only". No receipt or
manifest grants writes or resolves any legacy history. Generation 1 means first
HELPER manifest, not first-ever installation. Old secret items/journals are never
opened or removed; only the legacy install pin and app are moved into recovery.

Both installers cooperate on .install-lock; new runtime also rejects that lock.
The closed legacy runtime does not honor launch locks. Repeated process checks
and retiring its pin narrow but cannot eliminate a same-UID launch race. Stop all
launchers/jobs and do not launch either role during installation. Filesystem
checks/locks do not isolate malicious same-UID software. Failures retain locks,
BLOCKED and recovery evidence; do not retry, remove locks or roll back blindly.

Example (pins/paths supplied from independent operator review, never discovered):
  python3 Scripts/install-readonly-helper.py --artifact /private/path/release.app \
    --artifact-sha256 "$APP_TREE_SHA256" --certificate /private/path/public.der \
    --certificate-sha256 "$DER_SHA256" --receipt /private/path/review.json \
    --receipt-sha256 "$REVIEW_SHA256" --reviewed-commit "$FULL_COMMIT" \
    --install-readonly-helper --quiescent
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rotation = _load('readonly_rotation', 'rotate-local-helper.py')
legacy = _load('readonly_legacy', 'install-local-pilot.py')
layout, manifest = rotation.layout, rotation.manifest
APP_NAME, PIN_NAME, INSTALL_LOCK = legacy.APP_NAME, legacy.PIN_NAME, rotation.ROTATION_LOCK
RECEIPT_FIELDS = frozenset(('format', 'intent', 'reviewed_commit', 'artifact_sha256',
    'certificate_sha256', 'ui_cdhash', 'helper_cdhash', 'helper_sha256',
    'helper_tree_sha256', 'legacy_ui_cdhash', 'legacy_tree_sha256', 'legacy_pin_sha256'))


class InstallRejected(ValueError):
    def __init__(self, recovery=None):
        self.recovery = str(recovery) if recovery is not None else None
        super().__init__('read-only helper installation not confirmed; preserve recovery evidence')


def require(value):
    if not value:
        raise InstallRejected()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def read_public(path, limit):
    path = layout._path(path)
    parent = layout._open_directory(path.parent, private=True)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = layout._metadata(fd, directory=False, private=True)
        require(info.st_size <= limit)
        return layout._read(fd, limit)
    finally:
        os.close(fd)


def receipt(args):
    data = read_public(args.receipt, 8192)
    require(layout.digest(data) == args.receipt_sha256)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    value = json.loads(data.decode('ascii'), object_pairs_hook=unique)
    require(type(value) is dict and set(value) == RECEIPT_FIELDS)
    require(type(value['format']) is int and value['format'] == 1
            and value['intent'] == 'first-helper-read-only')
    for key in RECEIPT_FIELDS - {'format', 'intent'}:
        rotation._hex(value[key], 40 if key.endswith('cdhash') or key == 'reviewed_commit' else 64)
    require(value['reviewed_commit'] == args.reviewed_commit
            and value['artifact_sha256'] == args.artifact_sha256
            and value['certificate_sha256'] == args.certificate_sha256)
    require(data == canonical(value))
    return value


def app_files(app):
    relative = {name[len(layout.APP) + 1:] for name in layout._members(True)}
    files = layout._read_tree(app, relative)
    return layout._validate_bytes({layout.APP + '/' + k: v for k, v in files.items()}, True)


def old_tree(files):
    return layout.tree_pin({layout.APP + '/' + k: v for k, v in files.items()})


def verify_app(app, pins, certificate, work, *, split):
    roles = [(app, layout.UI_ID, pins['ui_cdhash'])]
    if split:
        roles.append((app / 'Contents/XPCServices/TailgateAuthority.xpc',
                      layout.HELPER_ID, pins['helper_cdhash']))
    for bundle, identifier, cdhash in roles:
        # Both resource seal and main executable must meet the exact same pins.
        for target in (bundle, bundle / ('Contents/MacOS/TailgateReview' if identifier == layout.UI_ID
                                         else 'Contents/MacOS/TailgateAuthority')):
            require(rotation.verify_native(target, identifier=identifier, certificate=certificate,
                                           cdhash=cdhash, work=work) is True)


def quiescent(work):
    out, _ = rotation._command(['/bin/ps', '-axww', '-o', 'comm='], work)
    roles = {'TailgateReview', 'TailgateAuthority'}
    lines = out.decode('utf-8', 'strict').splitlines()
    require(lines and not any(Path(line.strip()).name in roles for line in lines))
    return True


def _sync_tree(root):
    # Durably stage the bytes and all directory entries before cutover.
    for directory, dirs, files in os.walk(root, topdown=False, followlinks=False):
        for name in files:
            fd = os.open(Path(directory) / name, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        fd = layout._open_directory(directory, private=True)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def install(args):
    previous = os.umask(0o077)
    try:
        return verified_install(args)
    finally:
        os.umask(previous)


def verified_install(args):
    legacy.package.ordinary_caller()
    require(sys.platform == 'darwin' and args.install_readonly_helper is True and args.quiescent is True)
    require(os.stat('/dev/console').st_uid == os.getuid())
    for value, size in ((args.artifact_sha256, 64), (args.certificate_sha256, 64),
                        (args.receipt_sha256, 64), (args.reviewed_commit, 40)):
        rotation._hex(value, size)
    reviewed = receipt(args)
    certificate = read_public(args.certificate, 16384)
    require(hashlib.sha256(certificate).hexdigest() == args.certificate_sha256)
    artifact = layout._path(args.artifact)
    files = app_files(artifact)
    require(layout.tree_pin(files) == args.artifact_sha256
            and layout.tree_pin(layout._helper_subset(files)) == reviewed['helper_tree_sha256']
            and layout.digest(files[layout.HELPER_BINARY]) == reviewed['helper_sha256'])
    # Native checks happen on retained bytes too, not only a mutable source path.
    with tempfile.TemporaryDirectory(prefix='.readonly-preflight-', dir=artifact.parent) as work:
        selected = Path(work) / 'selected'
        layout._write_tree(selected, files)
        verify_app(selected / layout.APP, reviewed, certificate, work, split=True)
        require(app_files(selected / layout.APP) == files and app_files(artifact) == files)
        quiescent(work)
    return deploy(args, reviewed, certificate, files)


def deploy(args, reviewed, certificate, files):
    # Internal scratch-test seam only: CLI has NO target-home/path override.
    account = layout._path(legacy.home())
    active_parent = account / 'Applications'
    pin_directory = account / 'Library/Application Support/TailgateLocal'
    app = active_parent / APP_NAME
    artifact = layout._path(args.artifact)
    require(all(artifact != target and artifact not in target.parents and target not in artifact.parents
                for target in (active_parent, pin_directory)))
    fds, recovery = [], None
    try:
        def keep(fd):
            fds.append(fd)
            return fd
        parent = keep(layout._open_directory(active_parent))
        require(os.fstat(parent).st_uid == os.getuid())
        pin_parent = keep(manifest._parent(pin_directory))
        require(os.fstat(parent).st_dev == os.fstat(pin_parent).st_dev)
        # Shared with legacy installer and new runtime. Never remove stale locks.
        os.mkdir(INSTALL_LOCK, 0o700, dir_fd=pin_parent)
        os.fsync(pin_parent)
        require(not manifest._present(pin_parent, manifest.MANIFEST_NAME)
                and not manifest._present(pin_parent, manifest.LOCK_NAME))
        old_pin, old_data = legacy.read_pin(pin_parent)
        require(old_pin['certificate_sha256'] == args.certificate_sha256
                and old_pin['cdhash'] == reviewed['legacy_ui_cdhash']
                and layout.digest(old_data) == reviewed['legacy_pin_sha256'])
        old = legacy.installed_files(app)
        require(old_tree(old) == reviewed['legacy_tree_sha256'])
        recovery_name = '.readonly-helper-recovery-' + secrets.token_hex(16)
        os.mkdir(recovery_name, 0o700, dir_fd=parent)
        os.fsync(parent)
        recovery = active_parent / recovery_name
        recovery_fd = keep(layout._open_directory(recovery, private=True))
        verify_app(app, {'ui_cdhash': old_pin['cdhash']}, certificate, recovery, split=False)
        selected = recovery / 'selected'
        layout._write_tree(selected, files)
        verify_app(selected / layout.APP, reviewed, certificate, recovery, split=True)
        require(app_files(selected / layout.APP) == files and app_files(artifact) == files)
        # Public provenance only. No secret/journal inspection or history claim.
        legacy.package.write_file(recovery / 'review.json', canonical(reviewed))
        legacy.package.write_file(recovery / 'deployment.json', canonical({
            'format': 1, 'intent': 'first-helper-read-only', 'receipt_sha256': args.receipt_sha256,
            'note': 'Installation recovery only; legacy transaction history is unknown and unchanged.'}))
        _sync_tree(recovery)
        def old_verified():
            require(legacy.read_pin(pin_parent)[1] == old_data and legacy.installed_files(app) == old)
            verify_app(app, {'ui_cdhash': old_pin['cdhash']}, certificate, recovery, split=False)
            return quiescent(recovery)
        candidate = manifest.initial(ui_cdhash=reviewed['ui_cdhash'],
            certificate_sha256=args.certificate_sha256, helper_sha256=reviewed['helper_sha256'],
            helper_cdhash=reviewed['helper_cdhash'])
        blocked = manifest.begin_readonly_create(pin_directory, candidate,
                                                 readonly_release_verified=old_verified)
        require(old_verified() is True and manifest._read(pin_parent) == blocked)
        # Retire legacy admission FIRST. Even an old copied app cannot obtain a
        # new install-pin read after this rename. Already-running processes are
        # excluded by repeated discovery, not claimed to be atomically locked.
        rotation._exclusive(pin_parent, PIN_NAME, recovery_fd, 'previous-pin.json')
        os.fsync(pin_parent); os.fsync(recovery_fd)
        require(quiescent(recovery) is True and legacy.installed_files(app) == old)
        rotation._exclusive(parent, APP_NAME, recovery_fd, 'previous.app')
        os.fsync(parent); os.fsync(recovery_fd)
        require(quiescent(recovery) is True)
        selected_fd = keep(layout._open_directory(selected, private=True))
        rotation._exclusive(selected_fd, layout.APP, parent, APP_NAME)
        os.fsync(selected_fd); os.fsync(parent)
        def final_verify(pins):
            require(pins == blocked and not legacy.exists(pin_parent, PIN_NAME)
                    and app_files(app) == files and app_files(artifact) == files
                    and legacy.installed_files(recovery / 'previous.app') == old)
            require(read_public(recovery / 'previous-pin.json', 1024) == old_data)
            verify_app(app, reviewed, certificate, recovery, split=True)
            require(app_files(app) == files)
            return True
        ready = manifest.finish(pin_directory, blocked, artifacts_verified=final_verify, quiescent=lambda: quiescent(recovery))
        require(manifest.read_ready(pin_directory) == ready and quiescent(recovery) is True)
        os.rmdir(INSTALL_LOCK, dir_fd=pin_parent)
        try:
            os.fsync(pin_parent)
        except BaseException:
            # Do not return success with uncertain lock publication.
            os.mkdir(INSTALL_LOCK, 0o700, dir_fd=pin_parent)
            os.fsync(pin_parent)
            raise
        return {'format': 1, 'status': 'installed-readonly-helper', 'installed': True,
                'reviewed_commit': args.reviewed_commit, 'receipt_sha256': args.receipt_sha256,
                'artifact_sha256': args.artifact_sha256, 'recovery_directory': str(recovery)}
    except BaseException:
        raise InstallRejected(recovery) from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def invocation(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('artifact', 'artifact-sha256', 'certificate', 'certificate-sha256',
                 'receipt', 'receipt-sha256', 'reviewed-commit'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--install-readonly-helper', action='store_true', required=True,
                        help='explicit intent: install reviewed read-only release, never grant writes')
    parser.add_argument('--quiescent', action='store_true', required=True,
                        help='both roles and launchers/jobs stopped; do not launch during deployment')
    return parser.parse_args(argv)


def main(argv):
    return install(invocation(argv))


if __name__ == '__main__':
    try:
        result = main(sys.argv[1:])
    except InstallRejected as error:
        result = {'format': 1, 'status': 'rejected', 'installed': False}
        if error.recovery is not None:
            result.update(recovery_directory=error.recovery, recovery_required=True)
    except (Exception, KeyboardInterrupt):
        result = {'format': 1, 'status': 'rejected', 'installed': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    raise SystemExit(0 if result['status'] == 'installed-readonly-helper' else 3)
