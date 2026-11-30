#!/usr/bin/python3
"""Operator-only local pilot deployment. No signing, launch, credentials or network.

Trust inputs: independently approved public DER SHA256 and signed package tree
SHA256. The adjacent reviewed packager supplies the package-format verifier.
Same-UID concurrent mutation/launch is outside this tool's integrity boundary.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import tempfile
import types


def load_package():
    path = Path(__file__).with_name('package-local-review.sh')
    source = path.read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY\n', 1)[0]
    module = types.ModuleType('reviewed_local_package')
    exec(compile(source, str(path), 'exec'), module.__dict__)
    return module


package = load_package()
require = package.require
APP_NAME = 'Tailgate Local Review.app'
PIN_NAME = 'install-pin.json'


def no_grants(path, fd=None):
    """Normal macOS deny-delete ACLs are safe; any granting ACL is rejected."""
    if sys.platform != 'darwin':
        return
    opened = fd is None
    if opened:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    try:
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
    finally:
        if opened:
            os.close(fd)


# Unlike packaging, deployment must work beneath normal deny-delete home ACLs.
# Denials cannot confer write access. Grants remain forbidden.
package.no_acl = no_grants


def home():
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def checked_directory(fd, private=False):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()))
    require(not info.st_mode & 0o7022)
    if private:
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    no_grants(None, fd)
    return info


def open_directory(path):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        checked_directory(fd)
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            checked_directory(fd)
        require(os.fstat(fd).st_uid == os.getuid())
        return fd
    except BaseException:
        os.close(fd)
        raise


def child_directory(parent, name, private=False):
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        checked_directory(fd, private)
        require(os.fstat(fd).st_uid == os.getuid())
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_pin(parent):
    fd = os.open(PIN_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1)
        require(stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 1024)
        no_grants(None, fd)
        data = os.read(fd, 1025)
        require(len(data) == info.st_size)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(all(getattr(info, name) == getattr(after, name) for name in fields))
    finally:
        os.close(fd)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    pin = json.loads(data, object_pairs_hook=unique)
    require(isinstance(pin, dict) and set(pin) == {'version', 'certificate_sha256', 'cdhash'})
    require(type(pin['version']) is int and pin['version'] == 1)
    for key, length in (('certificate_sha256', 64), ('cdhash', 40)):
        require(isinstance(pin[key], str) and re.fullmatch('[0-9a-fA-F]{%d}' % length, pin[key]))
        pin[key] = pin[key].lower()
    return pin, data


def exists(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def rename_exclusive(source_fd, source, target_fd, target):
    """Darwin atomic no-replace publication, including directories and pin files."""
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    libc.renameatx_np.restype = ctypes.c_int
    if libc.renameatx_np(source_fd, os.fsencode(source), target_fd, os.fsencode(target), 4) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def quiescent(work):
    # Never kill or signal a process. Reject all TailgateReview processes, including
    # ones launched from other copies. The operator must also stop launchers/jobs.
    _, out, _ = package.command(['/bin/ps', '-axww', '-o', 'comm='], cwd=work)
    require(not any(Path(line.strip()).name == 'TailgateReview'
                    for line in out.decode('utf-8', 'strict').splitlines()))


def signature(app, args, certificate, work):
    hashes = []
    for target in (app, app / 'Contents/MacOS/TailgateReview'):
        with tempfile.TemporaryDirectory(prefix='.signature-', dir=work) as directory:
            scratch = Path(directory)
            package.verify_signature(target, args, certificate, scratch)
            # Match the runtime's one-certificate identity contract, not just its
            # leaf. A local certificate chain is not an accepted installation.
            entries = list(scratch.iterdir())
            require(len(entries) == 1 and re.fullmatch(r'leaf-[0-9a-f]{16}0', entries[0].name))
        _, out, err = package.command(['/usr/bin/codesign', '--display', '--verbose=4', target], cwd=work)
        values = re.findall(r'^CDHash=([0-9a-fA-F]{40})$', (out + err).decode('utf-8', 'strict'), re.M)
        require(len(values) == 1)
        hashes.append(values[0].lower())
        # Stronger than the packager's legacy acceptance of an empty entitlement
        # plist: the installation has no entitlement blob at all.
        _, out, _ = package.command(['/usr/bin/codesign', '--display', '--entitlements', '-', '--xml', target], cwd=work)
        require(not out.strip())
    require(hashes[0] == hashes[1])
    return hashes[0]


def installed_files(app):
    """Closed package bundle, without the external packaging record."""
    root = package.protected(app, directory=True)
    expected = {'Contents/MacOS/TailgateReview', 'Contents/Info.plist',
                'Contents/_CodeSignature/CodeResources'}
    directories = {'Contents', 'Contents/MacOS', 'Contents/_CodeSignature'}
    found = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            path = Path(directory) / name
            require(path.relative_to(root).as_posix() in directories)
            package.protected(path, directory=True, private=False)
        for name in files:
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            require(relative in expected)
            found[relative] = package.read_file(path, package.MAX_BINARY, private=False)
    require(set(found) == expected)
    require(package.plistlib.loads(found['Contents/Info.plist']) == package.INFO)
    require(os.access(root / 'Contents/MacOS/TailgateReview', os.X_OK))
    return found


def invocation(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', required=True, help='absolute private signed package directory')
    parser.add_argument('--artifact-sha256', required=True, help='independently retained signed package tree pin')
    parser.add_argument('--certificate', required=True, help='operator-supplied public DER only')
    parser.add_argument('--certificate-sha256', required=True, help='independently approved public DER SHA256')
    parser.add_argument('--quiescent', action='store_true', required=True,
                        help='acknowledge app/CLI/jobs stopped; do not launch during deployment')
    args = parser.parse_args(argv)
    package.ordinary_caller()  # Must precede any input reads or destination writes.
    require(sys.platform == 'darwin')
    require(os.stat('/dev/console').st_uid == os.getuid())
    package.pin(args.artifact_sha256)
    package.pin(args.certificate_sha256)
    return args


class InstallationFailed(Exception):
    def __init__(self, recovery):
        self.recovery = str(recovery)


def install(args):
    previous = os.umask(0o077)
    try:
        return verified_install(args)
    finally:
        os.umask(previous)


def verified_install(args):
    # Reject wrong artifact/public pin BEFORE creating deployment directories.
    files = package.package_files(args.artifact, True)
    require(package.tree_pin(files) == args.artifact_sha256)
    record = package.check_record(files, True)
    certificate = package.read_file(args.certificate, 16384)
    require(package.digest(certificate) == args.certificate_sha256)
    args.identity = hashlib.sha1(certificate).hexdigest()
    require(record['certificate_sha256'] == args.certificate_sha256 and record['identity'] == args.identity)
    require(record['designated_requirement'] == package.requirement(args.identity))
    package.pin(record['stage_sha256'])
    # Validate public x509 and the copied package before opening deployment paths.
    artifact = package.protected(args.artifact, directory=True)
    with tempfile.TemporaryDirectory(prefix='.tailgate-pilot-verify-', dir=artifact.parent) as temporary:
        work = Path(temporary)
        cert = package.public_certificate(args, work)
        candidate = work / 'candidate'
        candidate.mkdir(mode=0o700)
        for name, data in files.items():
            package.write_file(candidate / name, data, executable=name == package.BINARY)
        new_hash = signature(candidate / package.APP, args, cert, work)
        require(package.package_files(candidate, True) == files)
        require(package.package_files(artifact, True) == files)
        quiescent(work)
        return deploy(args, files, cert, new_hash)


def deploy(args, files, cert, new_hash):
    fds = []
    lock = False
    recovery = None
    pin_parent = None
    try:
        def keep(fd):
            fds.append(fd)
            return fd
        account = home()
        account_fd = keep(open_directory(account))
        applications = keep(child_directory(account_fd, 'Applications'))
        library = keep(child_directory(account_fd, 'Library'))
        support = keep(child_directory(library, 'Application Support'))
        pin_parent = keep(child_directory(support, 'TailgateLocal', private=True))
        # Only cooperating installers share this lock. Never remove a stale lock.
        os.mkdir('.install-lock', 0o700, dir_fd=pin_parent)
        lock = True
        require(os.fstat(applications).st_dev == os.fstat(pin_parent).st_dev)
        app = account / 'Applications' / APP_NAME
        app_present = exists(applications, APP_NAME)
        pin_present = exists(pin_parent, PIN_NAME)
        require(app_present == pin_present)  # No adoption or repair of unapproved installs.
        old_pin, old_data, old_files = None, None, None
        # Work is private and retained once any deployment mutation can occur.
        recovery_name = '.tailgate-pilot-recovery-' + os.urandom(16).hex()
        os.mkdir(recovery_name, 0o700, dir_fd=applications)
        recovery = app.parent / recovery_name
        recovery_fd = keep(os.open(recovery_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=applications))
        checked_directory(recovery_fd, private=True)
        if app_present:
            old_pin, old_data = read_pin(pin_parent)
            require(old_pin['certificate_sha256'] == args.certificate_sha256)
            old_files = installed_files(app)
            require(signature(app, args, cert, recovery) == old_pin['cdhash'])
        product = recovery / 'selected-package'
        product.mkdir(mode=0o700)
        for name, data in files.items():
            package.write_file(product / name, data, executable=name == package.BINARY)
        require(package.package_files(product, True) == files)
        require(signature(product / package.APP, args, cert, recovery) == new_hash)
        pin = {'version': 1, 'certificate_sha256': args.certificate_sha256, 'cdhash': new_hash}
        package.write_file(recovery / 'selected-pin.json', package.canonical(pin))
        # Operator recovery evidence only; never a live-write rollback mechanism.
        package.write_file(recovery / 'deployment.json', package.canonical({
            'format': 1, 'artifact_sha256': args.artifact_sha256,
            'previous_installation': app_present,
            'note': 'Recovery material for installation only; do not roll back live writes.'}))
        quiescent(recovery)
        if app_present:
            require(read_pin(pin_parent)[1] == old_data and installed_files(app) == old_files)
            require(signature(app, args, cert, recovery) == old_pin['cdhash'])
            rename_exclusive(applications, APP_NAME, recovery_fd, 'previous.app')
            rename_exclusive(pin_parent, PIN_NAME, recovery_fd, 'previous-pin.json')
        else:
            require(not exists(applications, APP_NAME) and not exists(pin_parent, PIN_NAME))
        # Recheck after retiring the old app. A detected launch leaves recovery
        # intact rather than attempting an unsafe automatic rollback.
        quiescent(recovery)
        product_fd = keep(open_directory(product))
        rename_exclusive(product_fd, package.APP, applications, APP_NAME)
        rename_exclusive(recovery_fd, 'selected-pin.json', pin_parent, PIN_NAME)
        require(installed_files(app) == {name[len(package.APP) + 1:]: data
                                       for name, data in files.items() if name.startswith(package.APP + '/')})
        require(read_pin(pin_parent)[0] == pin)
        require(signature(app, args, cert, recovery) == new_hash)
        require(package.package_files(args.artifact, True) == files)
        return {'format': 1, 'status': 'installed-local-pilot', 'installed': True,
                'artifact_sha256': args.artifact_sha256, 'recovery_directory': str(recovery)}
    except BaseException as error:
        if recovery is not None:
            raise InstallationFailed(recovery) from error
        raise
    finally:
        try:
            if lock:
                try:
                    os.rmdir('.install-lock', dir_fd=pin_parent)  # Only the empty lock we created.
                except OSError as error:
                    if recovery is not None:
                        raise InstallationFailed(recovery) from error
                    raise
        finally:
            for fd in reversed(fds):
                os.close(fd)


def main(argv):
    return install(invocation(argv))


if __name__ == '__main__':
    try:
        result = main(sys.argv[1:])
    except InstallationFailed as error:
        result = {'format': 1, 'status': 'rejected', 'installed': False,
                  'recovery_directory': error.recovery,
                  'recovery_required': True}
    except (Exception, KeyboardInterrupt):
        result = {'format': 1, 'status': 'rejected', 'installed': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    raise SystemExit(0 if result['status'] == 'installed-local-pilot' else 3)
