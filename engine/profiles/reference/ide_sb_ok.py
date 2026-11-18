#!/usr/bin/env python3
# 原版 app 自己的验收脚本（逐字取自 ClaudeChannel 二进制内嵌字符串）
# 用途：拿它去考我们移植的 profile，过了就说明「原版认的那一条」我们真做到了。
import os, socket, errno, subprocess, ctypes

try:
    r = subprocess.run(['/usr/sbin/ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'], capture_output=True)
    ioreg_blocked = (r.returncode != 0 and b'IOPlatformUUID' not in r.stdout)
except PermissionError:
    ioreg_blocked = True

s = socket.socket(); e7890 = s.connect_ex(('127.0.0.1', 7890)); s.close()
assert ioreg_blocked and e7890 == errno.EPERM and not os.path.exists('/Applications/WeChat.app'), \
    f"ioreg_blocked={ioreg_blocked} e7890={e7890} wechat={os.path.exists('/Applications/WeChat.app')}"

libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
iokit = ctypes.CDLL('/System/Library/Frameworks/IOKit.framework/IOKit')
cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
iokit.IOServiceMatching.restype = ctypes.c_void_p; iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
iokit.IOServiceGetMatchingService.restype = ctypes.c_uint; iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
iokit.IORegistryEntryCreateCFProperty.restype = ctypes.c_void_p; iokit.IORegistryEntryCreateCFProperty.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
cf.CFStringCreateWithCString.restype = ctypes.c_void_p; cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint]
svc = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b'IOPlatformExpertDevice'))
for p in (b'IOPlatformUUID', b'IOPlatformSerialNumber'):
    k = cf.CFStringCreateWithCString(None, p, 0x08000100)
    prop = iokit.IORegistryEntryCreateCFProperty(svc, k, None, 0)
    assert not prop, f"{p.decode()} 仍可读"
sz = ctypes.c_size_t(64); buf = ctypes.create_string_buffer(64)
assert libc.sysctlbyname(b'kern.uuid', buf, ctypes.byref(sz), None, 0) != 0, "kern.uuid 仍可读"
print('IDE_SB_OK')
