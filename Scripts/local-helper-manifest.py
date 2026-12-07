"""Reviewed-installer library, NOT a provisioning CLI or authentication authority.

The installer must independently verify both signed artifacts against approved
public pins before using this library. No function signs code, discovers a signer,
reads Keychain, selects a real install path or grants credential access. XPC peers
must independently verify running-code identity and compare the current manifest
on every operation, including immediately before a write is dispatched.

A transaction publishes BLOCKED before deployment and READY only after verified,
quiescent deployment. Readers must reject either a blocked state OR LOCK_NAME.
Interrupted publication retains the lock; this library never removes a preexisting
lock, repairs state, rolls back, or promotes a manifest merely because files exist.
The integrating installer owns a separately reviewed recovery procedure.

Account ownership, atomic rename, generation and a cooperative lock do not provide
same-UID authentication or nonrollbackable storage. A malicious same-account
process can replace all evidence. Generation is an equality token to clients;
only the reviewed installer advances it. A full state rollback is not detectable.
"""
import ctypes
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

UI_BUNDLE_ID = 'dev.tailgate.local-review'
HELPER_BUNDLE_ID = 'dev.tailgate.local-review.authority'
HELPER_RELATIVE_PATH = 'Contents/XPCServices/TailgateAuthority.xpc/Contents/MacOS/TailgateAuthority'
MANIFEST_NAME = 'helper-manifest.json'
LOCK_NAME = '.helper-manifest-lock'
MAX_MANIFEST = 4096
MAX_GENERATION = (1 << 64) - 1
FIELDS = frozenset(('version', 'generation', 'state', 'ui_bundle_id', 'previous_ui_cdhash',
                    'ui_cdhash', 'certificate_sha256', 'helper_bundle_id',
                    'helper_relative_path', 'helper_sha256', 'helper_cdhash'))


class ManifestRejected(ValueError):
    def __init__(self):
        super().__init__('helper installation not confirmed')


def require(value):
    if not value:
        raise ManifestRejected()


def validate(value):
    require(type(value) is dict and set(value) == FIELDS)
    require(type(value['version']) is int and value['version'] == 1)
    generation = value['generation']
    require(type(generation) is str and re.fullmatch(r'[0-9]{20}', generation))
    require(1 <= int(generation) <= MAX_GENERATION)
    require(value['state'] in ('blocked', 'ready'))
    require(value['ui_bundle_id'] == UI_BUNDLE_ID)
    require(value['helper_bundle_id'] == HELPER_BUNDLE_ID)
    require(value['helper_relative_path'] == HELPER_RELATIVE_PATH)
    for name, size in (('ui_cdhash', 40), ('helper_cdhash', 40),
                       ('certificate_sha256', 64), ('helper_sha256', 64)):
        require(type(value[name]) is str and re.fullmatch('[0-9a-f]{%d}' % size, value[name]))
    previous = value['previous_ui_cdhash']
    require(previous is None or (type(previous) is str and re.fullmatch('[0-9a-f]{40}', previous)
                                 and previous != value['ui_cdhash']))
    require((int(generation) == 1) == (previous is None))
    return dict(value)


def canonical(value):
    return (json.dumps(validate(value), sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def parse(data):
    require(type(data) is bytes and 0 < len(data) <= MAX_MANIFEST)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    try:
        return validate(json.loads(data.decode('ascii'), object_pairs_hook=unique))
    except (UnicodeError, json.JSONDecodeError, TypeError, OverflowError):
        raise ManifestRejected() from None


def initial(*, ui_cdhash, certificate_sha256, helper_sha256, helper_cdhash):
    """Build a BLOCKED candidate from independently verified installer inputs."""
    return validate(dict(version=1, generation='00000000000000000001', state='blocked',
                         ui_bundle_id=UI_BUNDLE_ID, previous_ui_cdhash=None, ui_cdhash=ui_cdhash,
                         certificate_sha256=certificate_sha256, helper_bundle_id=HELPER_BUNDLE_ID,
                         helper_relative_path=HELPER_RELATIVE_PATH, helper_sha256=helper_sha256,
                         helper_cdhash=helper_cdhash))


def rotation(current, *, ui_cdhash):
    """UI-only rotation: signer/helper/path cannot be changed through this API."""
    current = validate(current)
    require(current['state'] == 'ready' and int(current['generation']) < MAX_GENERATION)
    require(ui_cdhash not in (current['ui_cdhash'], current['previous_ui_cdhash']))
    return validate(dict(current, state='blocked', generation='%020d' % (int(current['generation']) + 1),
                         previous_ui_cdhash=current['ui_cdhash'], ui_cdhash=ui_cdhash))


def permits(value, *, generation, ui_cdhash, helper_sha256, helper_cdhash, certificate_sha256):
    """Equality predicate only. Values are NOT proof of actual process identity.

    Callers must obtain value via read_ready(), then independently verify both
    processes, not accept caller-supplied hash claims. A stale generation fails.
    """
    try:
        value = validate(value)
        return (value['state'] == 'ready' and value['generation'] == generation
                and value['ui_cdhash'] == ui_cdhash and value['helper_sha256'] == helper_sha256
                and value['helper_cdhash'] == helper_cdhash
                and value['certificate_sha256'] == certificate_sha256)
    except (ManifestRejected, TypeError):
        return False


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
            result = libc.acl_get_entry(acl, selector, ctypes.byref(entry))
            if result == -1:
                require(ctypes.get_errno() == errno.EINVAL)
                break
            tag = ctypes.c_int()
            require(result == 0 and libc.acl_get_tag_type(entry, ctypes.byref(tag)) == 0 and tag.value == 2)
            selector = -1
    finally:
        libc.acl_free(acl)


def _directory(fd, *, private=False, sticky_tmp=False):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()))
    if sticky_tmp:
        require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o1777)
    else:
        require(not info.st_mode & 0o7022)
    if private:
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    _no_grants(fd)


def _parent(path):
    require(os.getuid() != 0 and os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _directory(fd)
        current = Path('/')
        for index, part in enumerate(path.parts[1:]):
            current /= part
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            _directory(fd, private=index == len(path.parts) - 2, sticky_tmp=current == Path('/private/tmp'))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _present(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _read(parent):
    fd = os.open(MANIFEST_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= MAX_MANIFEST)
        _no_grants(fd)
        data = os.read(fd, MAX_MANIFEST + 1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(data) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields))
        return parse(data)
    finally:
        os.close(fd)


def read_ready(directory):
    """Runtime must reject missing/blocked manifest, lock or malformed metadata."""
    parent = _parent(directory)
    try:
        require(not _present(parent, LOCK_NAME))
        value = _read(parent)
        require(value['state'] == 'ready' and not _present(parent, LOCK_NAME))
        return value
    finally:
        os.close(parent)


def _rename_new(parent, source):
    require(sys.platform == 'darwin')
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    libc.renameatx_np.restype = ctypes.c_int
    if libc.renameatx_np(parent, os.fsencode(source), parent, os.fsencode(MANIFEST_NAME), 4) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _publish(parent, value, *, replacing):
    data = canonical(value)
    name = '.helper-manifest-' + secrets.token_hex(16)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        os.fchmod(fd, 0o600)
        offset = 0
        while offset < len(data):
            count = os.write(fd, data[offset:])
            require(count > 0)
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    # The cooperative lock covers check/replace. Same-UID races are out of scope.
    if replacing:
        _read(parent)  # Reject linked, replaced or unsafe existing manifest first.
        os.rename(name, MANIFEST_NAME, src_dir_fd=parent, dst_dir_fd=parent)
    else:
        _rename_new(parent, name)
    os.fsync(parent)


def _transaction(directory, action):
    parent = _parent(directory)
    acquired, removed = False, False
    try:
        os.mkdir(LOCK_NAME, 0o700, dir_fd=parent)
        acquired = True
        os.fsync(parent)
        result = action(parent)
        os.rmdir(LOCK_NAME, dir_fd=parent)
        removed = True
        os.fsync(parent)
        return result
    except BaseException:
        # Keep our lock on ANY interrupted/failed transaction, even if READY was
        # renamed before fsync failed. Never erase a preexisting lock. A failure
        # after lock removal gets a best-effort replacement lock before returning.
        if acquired and removed:
            try:
                os.mkdir(LOCK_NAME, 0o700, dir_fd=parent)
                os.fsync(parent)
            except OSError:
                pass
        raise
    finally:
        os.close(parent)


def begin_create(directory, candidate, *, fresh_install_verified):
    """Only an explicitly verified new installation, never missing-pin recovery.

    The installer must establish outside this library that this is genuinely a
    first authority install and legacy state is not incomplete/unresolved. A
    missing manifest alone proves neither. No callback is supplied by default.
    """
    candidate = validate(candidate)
    require(candidate['state'] == 'blocked' and candidate['generation'] == '00000000000000000001'
            and callable(fresh_install_verified))
    def action(parent):
        require(not _present(parent, MANIFEST_NAME))
        require(fresh_install_verified() is True)
        _publish(parent, candidate, replacing=False)
        return candidate
    return _transaction(directory, action)


def begin_readonly_create(directory, candidate, *, readonly_release_verified):
    """First HELPER manifest for a reviewed read-only legacy-to-helper release.

    Unlike begin_create(), this does not assert a first-ever authority install or
    resolved legacy history. The installer must verify the pinned legacy app/pin,
    reviewed read-only release and quiescence outside this library. READY pins
    identities only; neither this entry point nor its manifest admits writes.
    No existing helper manifest (even BLOCKED) may be adopted or replaced here.
    """
    candidate = validate(candidate)
    require(candidate['state'] == 'blocked' and candidate['generation'] == '00000000000000000001'
            and callable(readonly_release_verified))
    def action(parent):
        require(not _present(parent, MANIFEST_NAME))
        require(readonly_release_verified() is True)
        _publish(parent, candidate, replacing=False)
        return candidate
    return _transaction(directory, action)


def begin_rotation(directory, expected, *, ui_cdhash):
    expected = validate(expected)
    candidate = rotation(expected, ui_cdhash=ui_cdhash)
    def action(parent):
        require(_read(parent) == expected)
        _publish(parent, candidate, replacing=True)
        return candidate
    return _transaction(directory, action)


def finish(directory, expected_blocked, *, artifacts_verified, quiescent):
    """Installer-only final cutover, never a client-triggered promotion.

    Callbacks are the integrating reviewed installer's verifier and process/session
    quiescence checks, not claims read from the bundle, manifest or XPC client.
    Return literal True only after all installation checks succeed. No deployment
    mutation may follow this final publication. A false/throwing callback leaves
    BLOCKED plus the retained lock; recovery must be separately operator-reviewed.
    """
    expected_blocked = validate(expected_blocked)
    require(expected_blocked['state'] == 'blocked' and callable(artifacts_verified) and callable(quiescent))
    def action(parent):
        require(_read(parent) == expected_blocked)
        require(quiescent() is True)
        require(artifacts_verified(dict(expected_blocked)) is True)
        require(quiescent() is True)
        require(_read(parent) == expected_blocked)
        ready = dict(expected_blocked, state='ready')
        _publish(parent, ready, replacing=True)
        return ready
    return _transaction(directory, action)
