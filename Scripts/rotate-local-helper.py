"""Verified UI-only rotation for an ALREADY split local install; library only.

There is deliberately no CLI, first-install/admission, repair, rollback, signing,
Keychain access, or default quiescence assertion. The integrating reviewed
installer must supply its retained READY manifest, independently approved new
package/build pins, public certificate pin and a real process/session quiescence
check. A false or absent check denies; possession of files is not admission.

Both old and new closed layouts receive native strict signature verification.
Only the UI may change: the complete signed helper subtree must be byte-identical.
BLOCKED is published before any installed-app rename. Any failure thereafter
leaves BLOCKED (and possibly a retained manifest lock/recovery directory); no
automatic cleanup or rollback. A new package is READY only after final installed
bytes/signatures, unchanged artifact, and repeated quiescence checks succeed.

Filesystem checks/cooperative locks are NOT malicious-same-UID isolation or full
rollback detection. Process discovery belongs to the deployment-specific caller;
this library intentionally cannot turn a callback into an OS-level launch lock.
"""
import ctypes
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


layout = _load('tailgate_rotation_layout', 'package-helper-layout.py')
manifest = _load('tailgate_rotation_manifest', 'local-helper-manifest.py')
INSTALLED_APP = 'Tailgate Local Review.app'
# The production Swift reader already rejects this installer lock in the pin directory.
ROTATION_LOCK = '.install-lock'
MAX_TOOL_OUTPUT = 1024 * 1024


class RotationRejected(ValueError):
    def __init__(self):
        super().__init__('UI-only helper rotation not confirmed; do not retry or remove recovery evidence')


def require(value):
    if not value:
        raise RotationRejected()


def _hex(value, length):
    require(type(value) is str and re.fullmatch('[0-9a-f]{%d}' % length, value))
    return value


def _command(args, work):
    # Verification only; no signer key selection, inherited proxy/loader variables
    # or network-enabled codesign validation. Never expose raw tool diagnostics.
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(work),
           'TMPDIR': str(work) + '/', 'LANG': 'C', 'LC_ALL': 'C'}
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        result = subprocess.run([str(x) for x in args], cwd=work, env=env,
                                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                timeout=30, check=False)
        require(result.returncode == 0)
        stdout.seek(0); stderr.seek(0)
        out, err = stdout.read(MAX_TOOL_OUTPUT + 1), stderr.read(MAX_TOOL_OUTPUT + 1)
        require(len(out) <= MAX_TOOL_OUTPUT and len(err) <= MAX_TOOL_OUTPUT)
        return out, err


def _certificate(path, sha256):
    _hex(sha256, 64)
    path = layout._path(path)
    parent = layout._open_directory(path.parent, private=True)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        data = layout._read(fd, 16384)
    finally:
        os.close(fd)
    require(hashlib.sha256(data).hexdigest() == sha256)
    return data


def _verify_native(bundle, *, identifier, certificate, cdhash, work):
    """Native signature verification, not a hash-only verification callback.

    `certificate` is public DER whose SHA256 was already checked independently.
    Validates strict/all-architectures, exact leaf/id/cdhash/DR, hardened runtime,
    no team, no entitlements, and exactly one embedded public certificate.
    """
    require(identifier in (layout.UI_ID, layout.HELPER_ID))
    _hex(cdhash, 40)
    require(type(certificate) is bytes and 0 < len(certificate) <= 16384)
    leaf = hashlib.sha1(certificate).hexdigest()
    dr = 'identifier "' + identifier + '" and certificate leaf = H"' + leaf + '"'
    _command(['/usr/bin/codesign', '--verify', '--strict', '--all-architectures',
              '--test-requirement', '=' + dr + ' and cdhash H"' + cdhash + '"', bundle], work)
    out, err = _command(['/usr/bin/codesign', '--display', '--verbose=4', bundle], work)
    text = (out + err).decode('utf-8', 'strict')
    flags = re.search(r'flags=0x([0-9a-fA-F]+)', text)
    require(flags is not None and int(flags[1], 16) & 0x10000 and not int(flags[1], 16) & 2)
    require(re.search(r'^Identifier=' + re.escape(identifier) + r'$', text, re.M))
    require(re.search(r'^CDHash=' + cdhash + r'$', text, re.M))
    require(re.search(r'^TeamIdentifier=not set$', text, re.M))
    out, err = _command(['/usr/bin/codesign', '--display', '-r-', bundle], work)
    requirements = (out + err).decode('utf-8', 'strict')
    found = re.findall(r'^designated => (.+)$', requirements, re.M)
    require(found == [dr])
    out, _ = _command(['/usr/bin/codesign', '--display', '--entitlements', '-', '--xml', bundle], work)
    require(not out.strip())
    prefix = Path(work) / ('certificate-' + secrets.token_hex(8))
    _command(['/usr/bin/codesign', '--display', '--extract-certificates=' + str(prefix), bundle], work)
    leaf_path = Path(str(prefix) + '0')
    require(leaf_path.is_file() and not leaf_path.is_symlink() and leaf_path.read_bytes() == certificate)
    require(not Path(str(prefix) + '1').exists())
    leaf_path.unlink()
    return True


def verify_native(bundle, *, identifier, certificate, cdhash, work):
    """Public closed-error wrapper around the native, bounded verifier above."""
    try:
        return _verify_native(bundle, identifier=identifier, certificate=certificate, cdhash=cdhash, work=work)
    except Exception:
        raise RotationRejected() from None


def _installed_files(active_parent):
    app = Path(active_parent) / INSTALLED_APP
    relative = {name[len(layout.APP) + 1:] for name in layout._members(True)}
    files = layout._read_tree(app, relative)
    return layout._validate_bytes({layout.APP + '/' + k: v for k, v in files.items()}, True)


def _verify(root, *, files, pins, certificate, helper_tree_sha256, installed=False):
    app = Path(root) / (INSTALLED_APP if installed else layout.APP)
    helper = app / 'Contents/XPCServices/TailgateAuthority.xpc'
    require(layout.tree_pin(layout._helper_subset(files)) == helper_tree_sha256)
    require(layout.digest(files[layout.HELPER_BINARY]) == pins['helper_sha256'])
    with tempfile.TemporaryDirectory(prefix='.rotation-verify-', dir=Path(root).parent) as work:
        ui_verify = lambda p: verify_native(p, identifier=layout.UI_ID, certificate=certificate,
                                           cdhash=pins['ui_cdhash'], work=work)
        helper_verify = lambda p: verify_native(p, identifier=layout.HELPER_ID, certificate=certificate,
                                               cdhash=pins['helper_cdhash'], work=work)
        if installed:
            helper_verify(helper)
            ui_verify(app)
        else:
            layout.verify_signed_layout(root, helper_tree_sha256=helper_tree_sha256,
                                        verify_ui_signature=ui_verify,
                                        verify_helper_signature=helper_verify)
    return True


def _exclusive(source_fd, source, destination_fd, destination):
    require(os.uname().sysname == 'Darwin')
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    libc.renameatx_np.restype = ctypes.c_int
    if libc.renameatx_np(source_fd, os.fsencode(source), destination_fd, os.fsencode(destination), 4) != 0:
        raise RotationRejected()


def rotate(active_parent, pin_directory, artifact, *, expected_ready, artifact_sha256,
           approved_ui_cdhash, helper_tree_sha256, certificate_path,
           certificate_sha256, quiescent=None):
    """Rotate verified split UI only. No first-install or missing-pin recovery.

    `quiescent` is the reviewed installer's synchronous process/session check,
    not an IPC/user flag. There is no callable default. It is checked before
    BLOCKED, before each rename, and during final readiness publication.
    Returns the new READY manifest; recovery material is intentionally retained.
    """
    active_parent, pin_directory, artifact = map(layout._path, (active_parent, pin_directory, artifact))
    expected_ready = manifest.validate(expected_ready)
    require(expected_ready['state'] == 'ready' and callable(quiescent))
    _hex(artifact_sha256, 64); _hex(approved_ui_cdhash, 40); _hex(helper_tree_sha256, 64)
    require(expected_ready['certificate_sha256'] == certificate_sha256)
    require(artifact != active_parent and artifact not in active_parent.parents
            and active_parent not in artifact.parents and pin_directory != active_parent
            and pin_directory not in active_parent.parents and active_parent not in pin_directory.parents)
    parent = layout._open_directory(active_parent)
    try:
        require(os.fstat(parent).st_uid == os.getuid())
        pin_parent = manifest._parent(pin_directory)
    except BaseException:
        os.close(parent)
        raise RotationRejected() from None
    try:
        # No cooperating installer can rotate this active directory concurrently.
        os.mkdir(ROTATION_LOCK, 0o700, dir_fd=pin_parent)
        os.fsync(pin_parent)
        require(manifest.read_ready(pin_directory) == expected_ready)
        certificate = _certificate(certificate_path, certificate_sha256)
        old = _installed_files(active_parent)
        new = layout.read_layout(artifact, ui_signed=True)
        require(layout.tree_pin(new) == artifact_sha256)
        require(layout._helper_subset(old) == layout._helper_subset(new))
        require(layout.tree_pin(layout._helper_subset(old)) == helper_tree_sha256)
        candidate = manifest.rotation(expected_ready, ui_cdhash=approved_ui_cdhash)
        _verify(active_parent, files=old, pins=expected_ready, certificate=certificate,
                helper_tree_sha256=helper_tree_sha256, installed=True)
        _verify(artifact, files=new, pins=candidate, certificate=certificate,
                helper_tree_sha256=helper_tree_sha256)
        require(_installed_files(active_parent) == old and layout.read_layout(artifact, ui_signed=True) == new)
        require(quiescent() is True)
        blocked = manifest.begin_rotation(pin_directory, expected_ready, ui_cdhash=approved_ui_cdhash)
        # Private recovery retains old app and selected package after any failure.
        recovery_name = '.helper-ui-recovery-' + secrets.token_hex(16)
        os.mkdir(recovery_name, 0o700, dir_fd=parent)
        recovery = active_parent / recovery_name
        recovery_fd = layout._open_directory(recovery, private=True)
        try:
            selected = recovery / 'selected'
            layout._write_tree(selected, new)
            require(layout.read_layout(selected, ui_signed=True) == new)
            _verify(selected, files=new, pins=blocked, certificate=certificate,
                    helper_tree_sha256=helper_tree_sha256)
            require(manifest._read(pin_parent) == blocked)
            require(_installed_files(active_parent) == old and quiescent() is True)
            _exclusive(parent, INSTALLED_APP, recovery_fd, 'previous.app')
            os.fsync(recovery_fd); os.fsync(parent)
            selected_fd = layout._open_directory(selected, private=True)
            try:
                require(quiescent() is True)
                _exclusive(selected_fd, layout.APP, parent, INSTALLED_APP)
                os.fsync(selected_fd); os.fsync(parent)
            finally:
                os.close(selected_fd)
            def final_verify(pins):
                require(pins == blocked)
                require(_installed_files(active_parent) == new and layout.read_layout(artifact, ui_signed=True) == new)
                _verify(active_parent, files=new, pins=pins, certificate=certificate,
                        helper_tree_sha256=helper_tree_sha256, installed=True)
                require(_installed_files(active_parent) == new)
                return True
            ready = manifest.finish(pin_directory, blocked, artifacts_verified=final_verify, quiescent=quiescent)
            os.rmdir(ROTATION_LOCK, dir_fd=pin_parent)
            try:
                os.fsync(pin_parent)
            except BaseException:
                # Publication happened but durability is unconfirmed: block again.
                try:
                    os.mkdir(ROTATION_LOCK, 0o700, dir_fd=pin_parent)
                    os.fsync(pin_parent)
                except OSError:
                    pass
                raise
            return ready
        finally:
            os.close(recovery_fd)
    except (Exception, KeyboardInterrupt):
        # Retain our rotation lock as well as any BLOCKED state and old app.
        # No automatic retry, unblocking, cleanup or rollback after a failed call.
        raise RotationRejected() from None
    finally:
        os.close(parent)
        os.close(pin_parent)


if __name__ == '__main__':
    raise SystemExit('Library only: use the reviewed split installer; no direct rotation CLI is provided.')
