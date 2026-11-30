"""Local-review identity only; no credentials, signing, network or production trust.

An operator must independently provision install-pin.json (never copy pins from an
unverified bundle). The account-owned 0700 pin directory is an integrity assumption:
a malicious same-UID process can replace both the pin and app. This is NOT production
isolation. No CLI, environment variable or bundle metadata selects the trust anchor.
"""
import ctypes
import errno
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile

IDENTIFIER = 'dev.tailgate.local-review'
PIN_RELATIVE = 'Library/Application Support/TailgateLocal/install-pin.json'
APP_RELATIVE = 'Applications/Tailgate Local Review.app'
MAX_PIN = 1024
MAX_OUTPUT = 65536


def require(value):
    if not value:
        raise ValueError('local installation')


def home():
    # Ignore HOME and all caller-selected paths.
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def ordinary_user():
    require(sys.platform == 'darwin' and os.getuid() != 0)
    require(os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    require(not any(k in os.environ for k in ('SUDO_UID', 'SUDO_USER', 'SUDO_COMMAND')))
    require(os.stat('/dev/console').st_uid == os.getuid())


def safe_environment():
    user = pwd.getpwuid(os.getuid())
    return {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': user.pw_dir,
            'USER': user.pw_name, 'LOGNAME': user.pw_name,
            'LANG': 'C', 'LC_ALL': 'C'}


def safe_acl(fd):
    # Deny-only ACLs are normal on macOS home/Library directories. Reject all
    # grants rather than trying to interpret write rights/principals.
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    libc.acl_get_entry.restype = ctypes.c_int
    libc.acl_free.argtypes = [ctypes.c_void_p]
    libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    libc.acl_get_tag_type.restype = ctypes.c_int
    acl = libc.acl_get_fd_np(fd, 0x100)
    if not acl:
        require(ctypes.get_errno() == errno.ENOENT)
        return
    try:
        entry = ctypes.c_void_p()
        selector = 0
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


def checked_info(fd, *, directory=False, owned=False, private=False):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    require(info.st_uid == os.getuid() if owned else info.st_uid in (0, os.getuid()))
    require(not info.st_mode & 0o7022)  # no set-id/sticky or group/world writes
    if private:
        require(stat.S_IMODE(info.st_mode) == 0o700)
    if not directory:
        require(info.st_nlink == 1)
    safe_acl(fd)
    return info


def open_directory(path, *, private=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        checked_info(fd, directory=True)
        for index, part in enumerate(path.parts[1:]):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            last = index == len(path.parts) - 2
            checked_info(fd, directory=True, owned=last,
                         private=private and last)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_at(parent, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = checked_info(fd, owned=True)
        require(0 < before.st_size <= limit)
        data = bytearray()
        while len(data) <= before.st_size:
            chunk = os.read(fd, before.st_size + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        require(len(data) == before.st_size)
        require((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        return bytes(data)
    finally:
        os.close(fd)


def parse_pin(data):
    require(0 < len(data) <= MAX_PIN)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    value = json.loads(data, object_pairs_hook=unique)
    require(isinstance(value, dict) and set(value) == {'version', 'certificate_sha256', 'cdhash'})
    require(type(value['version']) is int and value['version'] == 1)
    for key, size in (('certificate_sha256', 64), ('cdhash', 40)):
        require(isinstance(value[key], str) and re.fullmatch('[0-9a-fA-F]{%d}' % size, value[key]))
        value[key] = value[key].lower()
    return value


def read_pin():
    path = home() / PIN_RELATIVE
    parent = open_directory(path.parent, private=True)
    try:
        return parse_pin(read_at(parent, path.name, MAX_PIN))
    finally:
        os.close(parent)


def check_tree(path):
    # Descriptor walk: no symlink or foreign/writable entry, no alternate executable.
    fd = open_directory(path)
    entries = [0]
    def walk(directory):
        checked_info(directory, directory=True, owned=True)
        with os.scandir(directory) as listing:
            for item in listing:
                entries[0] += 1
                require(entries[0] <= 4096)
                info = item.stat(follow_symlinks=False)
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                if stat.S_ISDIR(info.st_mode):
                    flags |= os.O_DIRECTORY
                child = os.open(item.name, flags, dir_fd=directory)
                try:
                    is_dir = stat.S_ISDIR(info.st_mode)
                    checked_info(child, directory=is_dir, owned=True)
                    if is_dir:
                        walk(child)
                finally:
                    os.close(child)
    try:
        walk(fd)
    finally:
        os.close(fd)


def command(arguments):
    # Disk-backed output, bounded reads; never expose tool diagnostics to callers.
    args = [str(x) for x in arguments]
    if '--extract-certificates' in args:
        i = args.index('--extract-certificates')
        args[i:i + 2] = ['--extract-certificates=' + args[i + 1]]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run(['/usr/bin/codesign'] + args,
                                stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                env=safe_environment(), cwd='/', timeout=15, check=False)
        require(result.returncode == 0)
        out.seek(0); err.seek(0)
        stdout, stderr = out.read(MAX_OUTPUT + 1), err.read(MAX_OUTPUT + 1)
        require(len(stdout) <= MAX_OUTPUT and len(stderr) <= MAX_OUTPUT)
        return stdout, stderr


def signing_display(data, pin):
    text = data.decode('utf-8', 'strict')
    def single(pattern):
        values = re.findall(pattern, text, re.M)
        require(len(values) == 1)
        return values[0]
    require(single(r'^Identifier=(.*)$') == IDENTIFIER)
    flags = int(single(r'^CodeDirectory .* flags=0x([0-9a-fA-F]+)(?:\([^\n]*\))? .*$'), 16)
    require(flags & 0x10000 and not flags & 2)
    require(single(r'^CDHash=([0-9a-fA-F]{40})$').lower() == pin['cdhash'])
    require(single(r'^TeamIdentifier=(.*)$') == 'not set')


def designated_requirement(certificate):
    # Requirement language uses SHA1 for leaf equality. SHA256 is independently
    # checked first; this SHA1 is not the trust anchor.
    return 'identifier "' + IDENTIFIER + '" and certificate leaf = H"' + hashlib.sha1(certificate).hexdigest() + '"'


def verify_installation():
    ordinary_user()
    pin = read_pin()  # fail before inspecting a bundle if independent anchor absent
    app = home() / APP_RELATIVE
    executable = app / 'Contents/MacOS/TailgateReview'
    check_tree(app)
    contents = open_directory(app / 'Contents')
    try:
        info = plistlib.loads(read_at(contents, 'Info.plist', 65536))
        require(info.get('CFBundleIdentifier') == IDENTIFIER and info.get('CFBundleExecutable') == 'TailgateReview')
        for profile in ('embedded.provisionprofile', 'embedded.mobileprovision'):
            try:
                os.stat(profile, dir_fd=contents, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ValueError('local installation')
    finally:
        os.close(contents)
    require(os.access(executable, os.X_OK))
    with tempfile.TemporaryDirectory(prefix='tailgate-local-public-') as directory:
        prefix = Path(directory) / 'certificate'
        command(['--display', '--extract-certificates', prefix, executable])
        require(sorted(os.listdir(directory)) == ['certificate0'])
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            certificate = read_at(fd, 'certificate0', 16384)
        finally:
            os.close(fd)
    require(hashlib.sha256(certificate).hexdigest() == pin['certificate_sha256'])
    requirement = designated_requirement(certificate)
    exact = requirement + ' and cdhash H"' + pin['cdhash'] + '"'
    for target in (app, executable):
        command(['--verify', '--strict', '--all-architectures', '-R', '=' + exact, target])
        out, err = command(['--display', '--verbose=4', target])
        signing_display(out + err, pin)
        out, err = command(['--display', '-r-', target])
        lines = re.findall(r'^designated => (.*)$', (out + err).decode('utf-8', 'strict'), re.M)
        require(len(lines) == 1 and lines[0].lower() == requirement.lower())
        out, _ = command(['--display', '--entitlements', '-', '--xml', target])
        require(not out.strip())  # no entitlement blob, not even an empty claim
    # A concurrent same-UID replacement is outside the integrity assumption. The
    # running app MUST also call LocalInstall.validate() before local operation.


def load_adapter(filename):
    path = str(Path(__file__).resolve().with_name(filename))
    loader = importlib.machinery.SourceFileLoader('local_' + filename.replace('-', '_'), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def submit_adapter():
    # A fresh private module instance: never change Developer ID adapters on disk
    # or add a generic executable override to their public interface.
    adapter = load_adapter('tailgate-submit')
    adapter.APP = str(home() / APP_RELATIVE)
    adapter.EXECUTABLE = adapter.APP + '/Contents/MacOS/TailgateReview'
    adapter.verify_installation = verify_installation
    adapter.safe_environment = safe_environment
    return adapter


def run(mode):
    require(mode in ('submit', 'lookup'))
    if mode == 'submit':
        adapter = submit_adapter()
    else:
        adapter = load_adapter('tailgate-lookup')
        adapter.common = submit_adapter
    import signal
    signal.signal(signal.SIGTERM, adapter.interrupted)
    result = adapter.main()
    raw = (json.dumps(result, separators=(',', ':')) + '\n').encode('ascii')
    try:
        os.write(sys.stdout.fileno(), raw)
    except OSError:
        pass
    success = 'applied' if mode == 'submit' else 'disclosed'
    return 0 if result['status'] == success else 3 if result['status'] == 'unknown' else 2
