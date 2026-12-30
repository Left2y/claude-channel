"""Local Mihomo controller HTTP transport and protected credential storage."""

import ctypes
import fcntl
import glob
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import sys
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from pathlib import PurePosixPath


class ControllerError(RuntimeError):
    """A controller error that can be shown directly to the user."""


_PARTY_GLOB = "/tmp/mihomo-party-*.sock"
_HTTP_ENDPOINT = re.compile(
    r"(?:http://)?(?:\[([0-9a-f:.]+)\]|([0-9.]+)):([0-9]{1,5})", re.IGNORECASE
)
_TOKEN = re.compile(r"[!-~]*")
_KEYCHAIN_SERVICE = b"app.alma.claude-channel-1to1.mihomo-controller"
_ITEM_NOT_FOUND = -25300  # errSecItemNotFound
_SECRET_DIR_DEFAULT = os.path.join(os.path.realpath(os.path.expanduser("~")), ".config", "alma", "claude-channel")


def normalize_endpoint(transport, endpoint):
    """Return the endpoint to persist and use as the credential key."""
    if transport == "party":
        return ""
    if transport == "unix":
        if isinstance(endpoint, str) and endpoint.startswith("/") and not any(
            ord(char) < 32 or ord(char) == 127 for char in endpoint
        ):
            path = str(PurePosixPath(endpoint))
            try:
                path.encode("utf-8")
            except UnicodeError:
                pass
            else:
                if path not in ("/", "//"):
                    return path
        raise ControllerError("请填写 Mihomo 控制器的 Unix 套接字绝对路径。")
    if transport == "http":
        match = _HTTP_ENDPOINT.fullmatch(endpoint.strip()) if isinstance(endpoint, str) else None
        if match:
            ipv6, ipv4, port_text = match.groups()
            port = int(port_text)
            try:
                address = ipaddress.ip_address(ipv6 or ipv4)
            except ValueError:
                pass
            else:
                if address.is_loopback and address.version == (6 if ipv6 else 4) and 0 < port <= 65535:
                    host = f"[{address}]" if ipv6 else str(address)
                    return f"http://{host}:{port}"
        raise ControllerError("请填写本机 HTTP 控制器的回环 IP 和端口，例如 127.0.0.1:9090 或 [::1]:9090。")
    raise ControllerError("未知的 Mihomo 控制器连接方式，请重新选择。")


def _validate_secret(secret):
    if not isinstance(secret, str) or not _TOKEN.fullmatch(secret):
        raise ControllerError("控制器密钥只能包含可见的 ASCII 字符，不能含空格或换行。")


def _secret_path():
    # Every shipped profile protects this directory, independently of config overrides.
    return os.path.join(_SECRET_DIR_DEFAULT, ".controller_secret")


@contextmanager
def _secret_lock(path):
    directory = os.path.dirname(path)
    if os.path.realpath(directory) != directory:
        raise ControllerError("控制器密钥目录不能重定向到其他位置。")
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(dfd).st_uid != os.getuid():
                raise PermissionError
            os.fchmod(dfd, 0o700)
            fd = os.open(".controller_secret.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=dfd)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                    raise PermissionError
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield dfd
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
    except OSError:
        raise ControllerError("无法访问或保护控制器密钥文件，请检查目录权限。") from None

def _read_secret_file(path, *, readonly=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError:
        raise ControllerError("无法访问或保护控制器密钥文件，请检查目录权限。") from None
    with os.fdopen(fd, encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ControllerError("控制器密钥文件类型或归属异常。")
        if not readonly:
            os.fchmod(stream.fileno(), 0o600)
        try:
            data = json.load(stream)
        except ValueError:
            raise ControllerError("控制器密钥文件已损坏，请恢复备份。") from None
    if not isinstance(data, dict):
        raise ControllerError("控制器密钥文件格式无效。")
    return data


def _write_secret_file(path, data, directory_fd):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(path), prefix=".secret-", mode="w",
                                         encoding="utf-8", delete=False) as stream:
            tmp = stream.name
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        tmp = None
        os.fsync(directory_fd)
    finally:
        if tmp is not None:
            os.unlink(tmp)


@lru_cache(maxsize=1)
def _legacy_keychain_api():
    """Load the APIs used to migrate this app's legacy generic-password items."""
    try:
        security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        ref = ctypes.c_void_p
        ref_out = ctypes.POINTER(ref)
        size = ctypes.c_uint32
        text = ctypes.c_char_p
        for name, args in (
            ("SecKeychainCopyDefault", (ref_out,)),
            ("SecKeychainFindGenericPassword", (ref, size, text, size, text, ctypes.POINTER(size), ref_out, ref_out)),
            ("SecKeychainItemFreeContent", (ref, ref)),
            ("SecKeychainItemDelete", (ref,)),
        ):
            function = getattr(security, name)
            function.argtypes = args
            function.restype = ctypes.c_int32
        core.CFRelease.argtypes = (ref,)
        core.CFRelease.restype = None
    except (OSError, AttributeError):
        return None
    return security, core.CFRelease


def _legacy_item(endpoint, *, remove=False):
    """None means unavailable. Empty means the item is absent or was removed."""
    api = _legacy_keychain_api()
    if api is None:
        return None
    security, release = api
    keychain, item, data = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    size = ctypes.c_uint32()
    account = endpoint.encode("utf-8") if endpoint else b"party"
    try:
        if security.SecKeychainCopyDefault(ctypes.byref(keychain)) != 0 or not keychain:
            return None
        status = security.SecKeychainFindGenericPassword(
            keychain, len(_KEYCHAIN_SERVICE), _KEYCHAIN_SERVICE, len(account), account,
            None if remove else ctypes.byref(size), None if remove else ctypes.byref(data), ctypes.byref(item))
        if status == _ITEM_NOT_FOUND:
            return ""
        if status != 0 or not item:
            return None
        if remove:
            return "" if security.SecKeychainItemDelete(item) in (0, _ITEM_NOT_FOUND) else None
        try:
            secret = ctypes.string_at(data, size.value).decode("ascii") if data else ""
        except UnicodeError:
            raise ControllerError("旧控制器密钥格式无效，请重新设置。") from None
        _validate_secret(secret)
        return secret
    finally:
        if data:
            security.SecKeychainItemFreeContent(None, data)
        if item:
            release(item)
        if keychain:
            release(keychain)


def _load_secret(endpoint):
    path = _secret_path()
    directory = os.path.dirname(path)
    if os.path.exists(directory) and os.path.realpath(directory) != directory:
        raise ControllerError("控制器密钥目录不能重定向到其他位置。")
    # Read-only fast path: never create directories, lock files, or mutate disk on read.
    if os.path.lexists(path):
        store = _read_secret_file(path, readonly=True)
        if endpoint in store:
            entry = store[endpoint]
            secret = entry.get("secret") if isinstance(entry, dict) else entry
            _validate_secret(secret)
            return secret
    secret = _legacy_item(endpoint)
    if not secret:
        return ""  # Stay read-only when no legacy secret exists or Keychain is unavailable.
    if os.environ.get("CLAUDE_GUARD_DRYRUN") == "1":
        return secret
    with _secret_lock(path) as directory_fd:
        store = _read_secret_file(path)
        if endpoint in store:
            entry = store[endpoint]
            existing = entry.get("secret") if isinstance(entry, dict) else entry
            _validate_secret(existing)
            return existing
        store[endpoint] = {"secret": secret, "retired": False}
        try:
            _write_secret_file(path, store, directory_fd)
        except OSError:
            raise ControllerError("无法访问或保护控制器密钥文件，请检查目录权限。") from None
        return secret


def retire_legacy_secret(endpoint):
    """Called only after an explicit upgrade has switched the active services."""
    path = _secret_path()
    with _secret_lock(path) as directory_fd:
        store = _read_secret_file(path)
        if endpoint not in store:
            return False
        entry = store[endpoint]
        if isinstance(entry, dict) and entry.get("retired") is True:
            return True
        secret = entry.get("secret") if isinstance(entry, dict) else entry
        _validate_secret(secret)
        store[endpoint] = {"secret": secret, "retired": False}
        _write_secret_file(path, store, directory_fd)
        if _legacy_item(endpoint, remove=True) is None:
            return False
        store[endpoint]["retired"] = True
        _write_secret_file(path, store, directory_fd)
        return True


def save_secret(endpoint, secret, *, publish=None):
    """Store a credential in the protected 0600 secret file, or delete it for an empty string."""
    _validate_secret(secret)
    if endpoint == "":
        transport = "party"
    elif isinstance(endpoint, str) and endpoint.startswith("/"):
        transport = "unix"
    else:
        transport = "http"
    endpoint = normalize_endpoint(transport, endpoint)
    path = _secret_path()
    with _secret_lock(path) as directory_fd:
        original = _read_secret_file(path)
        updated = dict(original)
        updated[endpoint] = {"secret": secret, "retired": False}
        _write_secret_file(path, updated, directory_fd)
        if publish is not None:
            try:
                publish()
            except BaseException:
                # Preserve an unknown/unmigrated item as absent, distinct from a deletion.
                _write_secret_file(path, original, directory_fd)
                raise


def _party_app_pid(path):
    match = re.fullmatch(rf"/(?:private/)?tmp/mihomo-party-{os.getuid()}-([1-9][0-9]{{0,9}})\.sock", path)
    if not match or int(match[1]) > 2**31 - 1:
        return None
    return int(match[1])


@lru_cache(maxsize=1)
def _proc_pidpath():
    fn = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    fn.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    fn.restype = ctypes.c_int
    return fn


def _process_path(pid):
    buf = ctypes.create_string_buffer(4096)  # PROC_PIDPATHINFO_MAXSIZE
    if _proc_pidpath()(pid, buf, len(buf)) <= 0:
        raise PermissionError("无法读取 Clash Party 控制器的进程身份。")
    return os.fsdecode(buf.value)


def _verify_unix_socket(path):
    """Allow user sockets and the privileged Clash Party service socket for this login."""
    my_uid = os.getuid()
    linfo = os.lstat(path)
    if stat.S_ISLNK(linfo.st_mode) and linfo.st_uid != my_uid:
        raise PermissionError("拒绝跟随非当前用户拥有的 Mihomo 控制器套接字符号链接。")
    info = os.stat(path)
    if not stat.S_ISSOCK(info.st_mode):
        raise OSError("指定路径不是 Unix 套接字。")
    if info.st_uid != my_uid:
        if not (sys.platform == "darwin" and info.st_uid == 0 and stat.S_ISSOCK(linfo.st_mode)
                and _party_app_pid(path) is not None):
            raise PermissionError("Mihomo 套接字不属于当前用户或其 Clash Party 特权服务。")
    return info


def _verify_unix_peer(sock, path, owner):
    if sys.platform == "darwin":
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        if ctypes.CDLL(None).getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            raise PermissionError("无法核验 Mihomo Unix 套接字对端身份。")
        peer_uid = uid.value
    elif hasattr(socket, "SO_PEERCRED"):
        credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        _, peer_uid, _ = struct.unpack("iII", credentials)
    else:
        raise PermissionError("系统不支持 Unix 套接字对端身份核验。")
    if peer_uid != owner:
        raise PermissionError("Mihomo 控制器进程身份与套接字所有者不一致。")
    if peer_uid == os.getuid():
        return

    # Privileged mode names the socket after the login UID and the frontend PID.
    # Verify the connected peer before sending even the first HTTP request.
    app_pid = _party_app_pid(path)
    if sys.platform != "darwin" or peer_uid != 0 or app_pid is None:
        raise PermissionError("Mihomo Unix 套接字对端不属于当前用户。")
    os.kill(app_pid, 0)  # The frontend must be accessible to this login.
    app_path = _process_path(app_pid)
    app_suffix = ".app/Contents/MacOS/Clash Party"
    if not app_path.endswith(app_suffix):
        raise PermissionError("套接字未关联运行中的 Clash Party。")
    peer_pid = sock.getsockopt(0, 2)  # Darwin SOL_LOCAL, LOCAL_PEERPID
    core_path = _process_path(peer_pid)
    sidecar = os.path.join(os.path.dirname(os.path.dirname(app_path)), "Resources", "sidecar")
    if os.path.dirname(core_path) != sidecar or os.path.basename(core_path) not in ("mihomo", "mihomo-alpha", "mihomo-smart"):
        raise PermissionError("套接字对端并非该 Clash Party 安装包内的 Mihomo 核心。")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        info = _verify_unix_socket(self.path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
            _verify_unix_peer(sock, self.path, info.st_uid)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _party_candidates(cfg):
    override = os.environ.get("MIHOMO_SOCK")
    if override:
        try:
            _verify_unix_socket(override)
        except (TimeoutError, socket.timeout, OSError):
            pass
        else:
            yield override
    pattern = cfg.get("sock_glob") or _PARTY_GLOB
    if not isinstance(pattern, str):
        raise ControllerError("Clash Party 控制器的套接字搜索路径无效，请检查配置。")
    candidates = []
    for path in glob.iglob(pattern):
        if path == override:
            continue
        try:
            info = _verify_unix_socket(path)
        except (TimeoutError, socket.timeout, OSError):
            continue
        candidates.append((info.st_mtime_ns, path))
    for _, path in sorted(candidates, reverse=True):
        yield path


def _connect_party(cfg, timeout):
    # Probe by opening the same connection that will carry the request. Fall
    # back only on connect failures so a mutating request is never replayed.
    for path in _party_candidates(cfg):
        conn = _UnixHTTPConnection(path, timeout)
        try:
            conn.connect()
        except (TimeoutError, socket.timeout, OSError, ValueError):
            continue
        return conn
    raise ControllerError("无法连接 Clash Party 控制器，请启动 Clash Party 并检查套接字权限。")


def _reject_json_constant(_):
    # Python otherwise accepts non-JSON literals such as NaN and Infinity.
    raise ValueError


def request(cfg, method, path, body=None, timeout=4.0, secret=None):
    """Send one local controller request and decode its JSON response."""
    transport = cfg.get("controller_transport", "party")
    endpoint = normalize_endpoint(transport, cfg.get("controller_endpoint", ""))
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or "#" in path
        or any(not 33 <= ord(char) <= 126 for char in path)
    ):
        raise ControllerError("Mihomo 请求路径无效，请检查控制器 API 路径。")
    data = None
    headers = {}
    if body is not None:
        try:
            data = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ControllerError("Mihomo 请求正文无法编码为 JSON，请检查请求参数。") from None
        headers["Content-Type"] = "application/json"
    if secret is not None:
        _validate_secret(secret)
    if transport == "party":
        conn = _connect_party(cfg, timeout)
    elif transport == "unix":
        conn = _UnixHTTPConnection(endpoint, timeout)
    else:
        host, port = endpoint[len("http://"):].rsplit(":", 1)
        conn = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=timeout)
    try:
        if secret is None and transport == "http":
            secret = _load_secret(endpoint)
        if secret and transport == "http":
            headers["Authorization"] = "Bearer " + secret
        try:
            conn.request(method, path, body=data, headers=headers)
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise ControllerError("Mihomo 控制器拒绝授权，请核对并重新保存控制器密钥。")
                if not 200 <= response.status < 300:
                    raise ControllerError(f"Mihomo 控制器返回 HTTP {response.status}，请检查端点和当前配置。")
                raw = response.read()
        except (TimeoutError, socket.timeout):
            raise ControllerError("连接或读取 Mihomo 控制器超时，请确认客户端正在运行后重试。") from None
        except PermissionError as exc:
            raise ControllerError(str(exc) or "拒绝访问 Mihomo 控制器，请检查套接字归属与权限。") from None
        except (OSError, http.client.HTTPException):
            raise ControllerError("无法与 Mihomo 控制器通信，请检查客户端、控制器地址和访问权限。") from None
    finally:
        conn.close()
    if not raw:
        return {}
    try:
        result = json.loads(raw, parse_constant=_reject_json_constant)
        if isinstance(result, dict):
            return result
    except (ValueError, RecursionError):
        pass
    raise ControllerError("Mihomo 控制器返回的 JSON 无效，请确认地址指向 Mihomo 外部控制器。")
