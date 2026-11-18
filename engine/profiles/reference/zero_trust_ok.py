#!/usr/bin/env python3
# 原版「桌面端零信任沙盒」验收脚本（同样取自二进制内嵌字符串）
import os, socket, errno, subprocess
for p in (os.path.expanduser('~'), os.path.expanduser('~/Documents'), '/Applications'):
    blocked = False
    try:
        os.listdir(p)
    except PermissionError:
        blocked = True
    assert blocked, f'exposed:{p}'
assert not os.path.exists('/Applications/v2rayN.app') and not os.path.exists('/Applications/WeChat.app')
s = socket.socket(); e7890 = s.connect_ex(('127.0.0.1', 7890)); s.close()
assert e7890 == errno.EPERM, f"7890 可连: {e7890}"
r = subprocess.run(['/usr/bin/defaults', 'read', '-g', 'AppleLanguages'], capture_output=True)
assert r.returncode != 0, "AppleLanguages 仍可读"
assert os.path.isdir(os.path.expanduser('~/ClaudeWorkspace'))
import ctypes
libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
sz = ctypes.c_size_t(64); buf = ctypes.create_string_buffer(64)
assert libc.sysctlbyname(b'kern.uuid', buf, ctypes.byref(sz), None, 0) != 0
print('SB_ZERO_TRUST_OK')
