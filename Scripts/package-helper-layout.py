"""Closed two-executable local-pilot layout library; no CLI or installation.

This does not sign, build, launch, import a certificate, access Keychain, or publish
an install pin. The integrating reviewed packager supplies independently retained
input hashes and native strict signature verifiers. Hash equality is NOT macOS
code-signature verification. Structural readers intentionally make no signature
claim. Staging keeps the ENTIRE signed helper subtree unchanged, including its
plist and resource seal; only the UI executable is replaced before UI signing.

Use stage_new_ui(new_directory, ui_binary=..., ui_sha256=...,
                  helper_bundle=..., helper_tree_sha256=...,
                  verify_helper_signature=native_verifier).
After separately signing the UI, call verify_signed_layout with BOTH verifiers.
Callbacks receive private copied bundle paths and must return exactly True after
checking the approved certificate, exact build, identifier, DR and protections.
Do not use a hash-only callback or a client-supplied approval as that verifier.

Protected paths are a filesystem safety check, not isolation from malicious
same-UID writers. Failure retains an incomplete private output for diagnosis;
there is no overwrite, repair, fallback, cleanup, install, or keychain action.
"""
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat
import sys
import tarfile

APP = 'TailgateLocalReview.app'
UI_ID = 'dev.tailgate.local-review'
HELPER_ID = 'dev.tailgate.local-review.authority'
HELPER_NAME = 'TailgateAuthority.xpc'
HELPER_ROOT = APP + '/Contents/XPCServices/' + HELPER_NAME
UI_BINARY = APP + '/Contents/MacOS/TailgateReview'
UI_PLIST = APP + '/Contents/Info.plist'
UI_SEAL = APP + '/Contents/_CodeSignature/CodeResources'
HELPER_BINARY = HELPER_ROOT + '/Contents/MacOS/TailgateAuthority'
HELPER_PLIST = HELPER_ROOT + '/Contents/Info.plist'
HELPER_SEAL = HELPER_ROOT + '/Contents/_CodeSignature/CodeResources'
MAX_BINARY = 128 * 1024 * 1024
MAX_SMALL = 1024 * 1024
MAX_ARCHIVE = 2 * MAX_BINARY + 4 * MAX_SMALL
UI_INFO = {
    'CFBundleIdentifier': UI_ID, 'CFBundleExecutable': 'TailgateReview',
    'CFBundleName': 'Tailgate Local Review', 'CFBundleDisplayName': 'Tailgate Local Review',
    'CFBundlePackageType': 'APPL', 'CFBundleShortVersionString': '0.1.0',
    'CFBundleVersion': '1', 'LSMinimumSystemVersion': '13.0',
    'NSHighResolutionCapable': True,
}
# Observed working prototype uses this standard application-scoped XPC shape.
# It launches on demand through XPC, not through an extra LaunchAgent/MachServices.
HELPER_INFO = {
    'CFBundleIdentifier': HELPER_ID, 'CFBundleExecutable': 'TailgateAuthority',
    'CFBundlePackageType': 'XPC!', 'CFBundleVersion': '1',
    'LSMinimumSystemVersion': '13.0',
    # Share the login security session (not other apps' item grants). Without this
    # a per-app XPC helper can see the user's unlocked login Keychain as locked.
    'XPCService': {'RunLoopType': 'NSRunLoop', 'ServiceType': 'Application',
                   'JoinExistingSession': True},
}


class LayoutRejected(ValueError):
    def __init__(self):
        super().__init__('helper package layout not confirmed')


def require(value):
    if not value:
        raise LayoutRejected()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _pin(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value))
    return value


def ui_plist():
    return plistlib.dumps(UI_INFO, sort_keys=True)


def helper_plist():
    return plistlib.dumps(HELPER_INFO, sort_keys=True)


def tree_pin(files):
    require(type(files) is dict and all(type(k) is str and type(v) is bytes for k, v in files.items()))
    return digest((json.dumps({k: digest(v) for k, v in files.items()},
                             sort_keys=True, separators=(',', ':')) + '\n').encode('ascii'))


def _members(ui_signed):
    require(type(ui_signed) is bool)
    return {UI_BINARY, UI_PLIST, HELPER_BINARY, HELPER_PLIST, HELPER_SEAL} | ({UI_SEAL} if ui_signed else set())


def _directories(files):
    return {str(p) for name in files for p in PurePosixPath(name).parents if str(p) != '.'}


def _validate_bytes(files, ui_signed):
    require(set(files) == _members(ui_signed))
    for name, data in files.items():
        limit = MAX_BINARY if name in (UI_BINARY, HELPER_BINARY) else MAX_SMALL
        require(type(data) is bytes and 0 < len(data) <= limit)
    # Require exact deterministic bytes, not a decoder which accepts duplicate
    # plist keys, extra fields, type coercions, or an alternate executable name.
    require(files[UI_PLIST] == ui_plist() and files[HELPER_PLIST] == helper_plist())
    return files


def _no_grants(fd):
    if sys.platform != 'darwin':
        return
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, 0x100)
    if not acl:
        require(ctypes.get_errno() == errno.ENOENT)
        return
    try:
        entry, selector = ctypes.c_void_p(), 0
        while True:
            ctypes.set_errno(0)
            rc = libc.acl_get_entry(acl, selector, ctypes.byref(entry))
            if rc == -1:
                require(ctypes.get_errno() == errno.EINVAL)
                break
            tag = ctypes.c_int()
            require(rc == 0 and libc.acl_get_tag_type(entry, ctypes.byref(tag)) == 0 and tag.value == 2)
            selector = -1
    finally:
        libc.acl_free(acl)


def _metadata(fd, *, directory, private=False, sticky=False):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    require(info.st_uid in ((0, os.getuid()) if directory and not private else (os.getuid(),)))
    if sticky:
        require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o1777)
    else:
        require(not info.st_mode & 0o7022)
    if private:
        require(not info.st_mode & 0o077)
    if not directory:
        require(info.st_nlink == 1)
    _no_grants(fd)
    return info


def _path(path):
    require(os.getuid() != 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    require(not any(k in os.environ for k in ('SUDO_USER', 'SUDO_UID', 'SUDO_COMMAND')))
    p = Path(path)
    require(p.is_absolute() and '..' not in p.parts)
    require(not any(p == v or v in p.parents for v in map(Path, ('/Applications', '/Library', '/System', '/private/etc', '/private/var/root'))))
    return p


def _open_directory(path, private=False):
    path = _path(path)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _metadata(fd, directory=True)
        walked = Path('/')
        for component in path.parts[1:]:
            walked /= component
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            _metadata(fd, directory=True, private=private and walked == path, sticky=walked == Path('/private/tmp'))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(fd, limit, *, executable=False):
    before = _metadata(fd, directory=False)
    require(0 < before.st_size <= limit and (not executable or before.st_mode & stat.S_IXUSR))
    chunks, size = [], 0
    while size <= limit:
        part = os.read(fd, min(65536, limit + 1 - size))
        if not part:
            break
        chunks.append(part)
        size += len(part)
    after = _metadata(fd, directory=False)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(size == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields))
    return b''.join(chunks)


def _read_binary(path):
    p = _path(path)
    parent = _open_directory(p.parent)
    try:
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        return _read(fd, MAX_BINARY, executable=True)
    finally:
        os.close(fd)


def _read_tree(root, files):
    dirs, found = _directories(files), {}
    root_fd = _open_directory(root, private=True)
    def walk(fd, prefix=''):
        before = _metadata(fd, directory=True)
        for name in os.listdir(fd):
            relative = prefix + name
            require(relative in files or relative in dirs)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            if relative in dirs:
                flags |= os.O_DIRECTORY
            child = os.open(name, flags, dir_fd=fd)
            try:
                if relative in dirs:
                    walk(child, relative + '/')
                else:
                    limit = MAX_BINARY if '/MacOS/' in relative else MAX_SMALL
                    found[relative] = _read(child, limit, executable='/MacOS/' in relative)
            finally:
                os.close(child)
        after = _metadata(fd, directory=True)
        require((before.st_ino, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
    try:
        walk(root_fd)
    finally:
        os.close(root_fd)
    require(set(found) == set(files))
    return found


def _helper_files(root):
    expected = {'Contents/Info.plist', 'Contents/MacOS/TailgateAuthority', 'Contents/_CodeSignature/CodeResources'}
    files = _read_tree(root, expected)
    require(files['Contents/Info.plist'] == helper_plist())
    return files


def read_layout(root, *, ui_signed):
    """Protected, closed filesystem structure only; does NOT verify signatures."""
    try:
        return _validate_bytes(_read_tree(root, _members(ui_signed)), ui_signed)
    except (OSError, TypeError, ValueError) as error:
        raise LayoutRejected() from None


def archive_layout(data, *, ui_signed):
    """Inspect uncompressed bundle tar bytes, without extraction or code execution.

    This is NOT a source/Git archive verifier: retained archive/commit provenance
    remains the packager's responsibility. All names, modes and types are checked.
    """
    require(type(data) is bytes and 0 < len(data) <= MAX_ARCHIVE)
    files, seen, allowed = {}, set(), _members(ui_signed)
    directories = _directories(allowed)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
            for entry in archive:
                name = entry.name.rstrip('/') if entry.isdir() else entry.name
                parts = name.split('/')
                require(name and not name.startswith('/') and all(p not in ('', '.', '..') for p in parts))
                require(str(PurePosixPath(name)) == name and name not in seen and len(seen) < 32)
                seen.add(name)
                require(not entry.pax_headers.get('linkpath') and not entry.issparse() and not entry.mode & 0o7022)
                if entry.isdir():
                    require(name in directories)
                else:
                    require(entry.isreg() and name in allowed)
                    limit = MAX_BINARY if name in (UI_BINARY, HELPER_BINARY) else MAX_SMALL
                    require(0 < entry.size <= limit)
                    stream = archive.extractfile(entry)
                    require(stream is not None)
                    files[name] = stream.read(limit + 1)
                    require(len(files[name]) == entry.size)
        return _validate_bytes(files, ui_signed)
    except (tarfile.TarError, OSError, ValueError, TypeError):
        raise LayoutRejected() from None


def _helper_subset(files):
    return {k[len(HELPER_ROOT) + 1:]: v for k, v in files.items() if k.startswith(HELPER_ROOT + '/')}


def _verified(callback, bundle):
    require(callable(callback))
    try:
        require(callback(bundle) is True)
    except Exception:
        raise LayoutRejected() from None


def _write_tree(output, files):
    # Exclusive root creation means an existing artifact is never overwritten.
    os.mkdir(output, 0o700)
    root_fd = _open_directory(output, private=True)
    try:
        for name, data in sorted(files.items()):
            parent = os.dup(root_fd)
            try:
                for part in PurePosixPath(name).parts[:-1]:
                    try:
                        os.mkdir(part, 0o700, dir_fd=parent)
                    except FileExistsError:
                        pass
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                    _metadata(child, directory=True, private=True)
                    os.close(parent)
                    parent = child
                mode = 0o700 if name in (UI_BINARY, HELPER_BINARY) else 0o600
                fd = os.open(PurePosixPath(name).name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=parent)
                try:
                    offset = 0
                    while offset < len(data):
                        count = os.write(fd, data[offset:])
                        require(count > 0)
                        offset += count
                finally:
                    os.close(fd)
            finally:
                os.close(parent)
    finally:
        os.close(root_fd)


def stage_new_ui(output, *, ui_binary, ui_sha256, helper_bundle,
                 helper_tree_sha256, verify_helper_signature):
    """Stage pinned UI bytes plus a verified, byte-identical signed helper.

    Output is an UNSIGNED UI bundle: never installation or launch authority.
    The helper's signature is checked on the private copy before return.
    """
    try:
        output, ui_binary, helper_bundle = map(_path, (output, ui_binary, helper_bundle))
        require(callable(verify_helper_signature))
        _pin(ui_sha256)
        _pin(helper_tree_sha256)
        require(helper_bundle.name == HELPER_NAME and output not in ui_binary.parents
                and output not in helper_bundle.parents and helper_bundle not in output.parents
                and output != helper_bundle and output != ui_binary
                and helper_bundle not in ui_binary.parents and ui_binary != helper_bundle)
        parent = _open_directory(output.parent, private=True)
        os.close(parent)
        require(not os.path.lexists(output))
        ui = _read_binary(ui_binary)
        require(digest(ui) == ui_sha256)
        helper = _helper_files(helper_bundle)
        require(tree_pin(helper) == helper_tree_sha256)
        files = {UI_BINARY: ui, UI_PLIST: ui_plist()}
        files.update({HELPER_ROOT + '/' + k: v for k, v in helper.items()})
        _validate_bytes(files, False)
        _write_tree(output, files)
        _verified(verify_helper_signature, output / HELPER_ROOT)
        require(read_layout(output, ui_signed=False) == files)
        require(_helper_files(helper_bundle) == helper and _read_binary(ui_binary) == ui)
        return files
    except (OSError, TypeError, ValueError):
        raise LayoutRejected() from None


def verify_signed_layout(root, *, helper_tree_sha256,
                         verify_ui_signature, verify_helper_signature):
    """Combine closed-layout checks with independent strict signature checks.

    This function does not itself implement the native verifiers. Both are
    mandatory; callbacks must verify the exact independently approved identity
    and build, rather than discover trust from the artifact being verified.
    """
    _pin(helper_tree_sha256)
    require(callable(verify_ui_signature) and callable(verify_helper_signature))
    root = _path(root)
    files = read_layout(root, ui_signed=True)
    require(tree_pin(_helper_subset(files)) == helper_tree_sha256)
    _verified(verify_helper_signature, root / HELPER_ROOT)
    _verified(verify_ui_signature, root / APP)
    require(read_layout(root, ui_signed=True) == files)
    return files
