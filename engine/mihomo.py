"""Local Mihomo controller HTTP transport and macOS credential storage."""

import ctypes
import glob
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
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
_DUPLICATE_ITEM = -25299  # errSecDuplicateItem


def normalize_endpoint(transport, endpoint):
    """Return the endpoint to persist and use as the Keychain account."""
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


@lru_cache(maxsize=1)
def _keychain_api():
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
            ("SecKeychainAddGenericPassword", (ref, size, text, size, text, size, text, ref_out)),
            ("SecKeychainItemFreeContent", (ref, ref)),
            ("SecKeychainItemModifyAttributesAndData", (ref, ref, size, text)),
            ("SecKeychainItemDelete", (ref,)),
        ):
            function = getattr(security, name)
            function.argtypes = args
            function.restype = ctypes.c_int32
        core.CFRelease.argtypes = (ref,)
        core.CFRelease.restype = None
    except (OSError, AttributeError):
        raise ControllerError("无法访问 macOS 钥匙串，请在当前 macOS 用户的会话中重试。") from None
    return security, core.CFRelease


def _check_keychain(status):
    if status:
        raise ControllerError(f"无法访问 macOS 钥匙串（错误 {status}），请解锁默认钥匙串并检查访问权限。")


def _keychain_item(endpoint):
    # Both the setup CLI and the per-user LaunchAgent run the same Python
    # executable. Use the default file-based Keychain and its default item ACL.
    security, release = _keychain_api()
    keychain = ctypes.c_void_p()
    account = endpoint.encode("utf-8") if endpoint else b"party"
    _check_keychain(security.SecKeychainCopyDefault(ctypes.byref(keychain)))
    return security, release, keychain, (keychain, len(_KEYCHAIN_SERVICE), _KEYCHAIN_SERVICE, len(account), account)


def _load_secret(endpoint):
    security, release, keychain, query = _keychain_item(endpoint)
    data = ctypes.c_void_p()
    size = ctypes.c_uint32()
    try:
        status = security.SecKeychainFindGenericPassword(*query, ctypes.byref(size), ctypes.byref(data), None)
        if status == _ITEM_NOT_FOUND:
            return ""
        _check_keychain(status)
        try:
            secret = ctypes.string_at(data, size.value).decode("ascii")
        except UnicodeError:
            raise ControllerError("钥匙串中的控制器密钥格式无效，请重新保存。") from None
        _validate_secret(secret)
        return secret
    finally:
        if data:
            security.SecKeychainItemFreeContent(None, data)
        release(keychain)


def save_secret(endpoint, secret):
    """Store a credential in the user's Keychain, or delete it for an empty string."""
    _validate_secret(secret)
    if endpoint == "":
        transport = "party"
    elif isinstance(endpoint, str) and endpoint.startswith("/"):
        transport = "unix"
    else:
        transport = "http"
    endpoint = normalize_endpoint(transport, endpoint)
    security, release, keychain, query = _keychain_item(endpoint)
    item = ctypes.c_void_p()
    try:
        if secret:
            data = secret.encode("ascii")
            status = security.SecKeychainAddGenericPassword(*query, len(data), data, None)
            if status != _DUPLICATE_ITEM:
                _check_keychain(status)
                return
        status = security.SecKeychainFindGenericPassword(*query, None, None, ctypes.byref(item))
        if not secret and status == _ITEM_NOT_FOUND:
            return
        _check_keychain(status)
        if secret:
            _check_keychain(security.SecKeychainItemModifyAttributesAndData(item, None, len(data), data))
        else:
            status = security.SecKeychainItemDelete(item)
            if status != _ITEM_NOT_FOUND:
                _check_keychain(status)
    finally:
        if item:
            release(item)
        release(keychain)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _party_candidates(cfg):
    override = os.environ.get("MIHOMO_SOCK")
    if override:
        yield override
    pattern = cfg.get("sock_glob") or _PARTY_GLOB
    if not isinstance(pattern, str):
        raise ControllerError("Clash Party 控制器的套接字搜索路径无效，请检查配置。")
    candidates = []
    for path in glob.iglob(pattern):
        if path == override:
            continue
        try:
            info = os.stat(path)
        except OSError:
            continue
        if stat.S_ISSOCK(info.st_mode):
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
        except (OSError, ValueError):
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
        if secret:
            headers["Authorization"] = "Bearer " + secret
        try:
            conn.request(method, path, body=data, headers=headers)
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise ControllerError("Mihomo 控制器拒绝授权，请核对并重新保存控制器密钥。")
                if not 200 <= response.status < 300:
                    raise ControllerError(f"Mihomo 控制器返回 HTTP {response.status}，请检查端点和当前配置。")
                raw = response.read()
        except TimeoutError:
            raise ControllerError("连接或读取 Mihomo 控制器超时，请确认客户端正在运行后重试。") from None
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
