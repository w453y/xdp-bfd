# SPDX-License-Identifier: GPL-2.0
"""A bfddp client standing in for bfdd.

bfddp.py HOST:PORT|PATH [SRC DST LID [key=val ...]] ...
  keys: ifindex ifname mult tx rx flags ttl ver
Sends one DP_ADD_SESSION per session and prints "open" if the engine keeps
the connection for HOLD seconds (default 2), "closed" if it drops it.
"""

import ipaddress
import os
import socket
import struct
import sys
import time

DP_ADD_SESSION = 2
SESSION_IPV6 = 1 << 4


def _addr(a):
    ip = ipaddress.ip_address(a)
    # IPv4 sits in the first four bytes.
    return ip.packed if ip.version == 6 else ip.packed + bytes(12)


def add_session(src, dst, lid, **kv):
    flags = int(kv.get("flags", 0))
    if ipaddress.ip_address(dst).version == 6:
        flags |= SESSION_IPV6
    body = struct.pack(
        "!I16s16sIIIIIIBBHI64s",
        flags,
        _addr(src),
        _addr(dst),
        lid,
        int(kv.get("tx", 300000)),
        int(kv.get("rx", 300000)),
        0,
        0,
        0,
        int(kv.get("ttl", 255)),
        int(kv.get("mult", 3)),
        0,
        int(kv.get("ifindex", 0)),
        str(kv.get("ifname", "")).encode(),
    )
    hdr = struct.pack(
        "!BBHHH", int(kv.get("ver", 1)), 0, DP_ADD_SESSION, 0, 8 + len(body)
    )
    return hdr + body


def connect(target):
    if target.startswith("/"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(target)
        return s
    host, port = target.rsplit(":", 1)
    return socket.create_connection((host, int(port)))


def hold(s, secs):
    """True if the engine kept the connection open."""
    s.settimeout(0.2)
    end = time.time() + secs
    while time.time() < end:
        try:
            if not s.recv(4096):
                return False
        except socket.timeout:
            pass
        except ConnectionResetError:
            return False
    return True


def main():
    s = connect(sys.argv[1])
    args = sys.argv[2:]
    i = 0
    while i < len(args):
        src, dst, lid = args[i], args[i + 1], int(args[i + 2])
        i += 3
        kv = {}
        while i < len(args) and "=" in args[i]:
            k, v = args[i].split("=", 1)
            kv[k] = v
            i += 1
        try:
            s.sendall(add_session(src, dst, lid, **kv))
        except (BrokenPipeError, ConnectionResetError):
            print("closed")
            return
    print("open" if hold(s, float(os.environ.get("HOLD", "2"))) else "closed")


if __name__ == "__main__":
    main()
