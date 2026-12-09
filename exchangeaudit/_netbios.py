"""NetBIOS name service (UDP 137): node status (NBSTAT) queries — computer name, workgroup / domain, logged-on
names, MAC address and whether the host is a domain controller (<1C> group name)."""
from __future__ import annotations

import os
import socket
import struct
from typing import Optional

SUFFIXES = {0x00: "workstation", 0x03: "messenger", 0x20: "file server", 0x1B: "domain master browser",
            0x1C: "domain controller", 0x1D: "master browser", 0x1E: "browser election", 0x01: "master browser group"}


def nbstat_request(tid: Optional[int] = None) -> bytes:
    tid = tid if tid is not None else int.from_bytes(os.urandom(2), "big")
    name = b"\x20" + b"CK" + b"A" * 30 + b"\x00"  # "*" padded, first-level encoded
    return struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + name + struct.pack(">HH", 0x21, 1)


def parse_nbstat(data: bytes) -> Optional[dict]:
    if len(data) < 57:
        return None
    p = 12
    if data[p] & 0xC0 == 0xC0:
        p += 2
    else:
        while p < len(data) and data[p] != 0:
            p += data[p] + 1
        p += 1
    p += 4 + 4  # type, class, ttl
    rdlen = struct.unpack(">H", data[p:p + 2])[0]
    p += 2
    num = data[p]
    p += 1
    names = []
    for _ in range(num):
        if p + 18 > len(data):
            break
        raw = data[p:p + 15].decode("latin-1").rstrip()
        suffix = data[p + 15]
        flags = struct.unpack(">H", data[p + 16:p + 18])[0]
        names.append({"name": raw, "suffix": suffix, "group": bool(flags & 0x8000), "active": bool(flags & 0x0400)})
        p += 18
    mac = data[p:p + 6]
    out = {"names": names, "computer": "", "domain": "", "users": [], "is_dc": False, "mac": ""}
    for n in names:
        if n["suffix"] == 0x00 and not n["group"] and not out["computer"]:
            out["computer"] = n["name"]
        elif n["suffix"] == 0x00 and n["group"] and not out["domain"]:
            out["domain"] = n["name"]
        elif n["suffix"] == 0x1C and n["group"]:
            out["is_dc"] = True
        elif n["suffix"] == 0x03 and not n["group"] and n["name"] != out["computer"] and not n["name"].startswith("__"):
            out["users"].append(n["name"])
    if len(mac) == 6 and mac != b"\x00" * 6:
        out["mac"] = ":".join("%02x" % b for b in mac)
    return out if names else None


def nbstat(host: str, timeout: float = 2.0, port: int = 137) -> Optional[dict]:
    """Blocking NBSTAT query (run it in a thread)."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        req = nbstat_request()
        s.sendto(req, (host, port))
        while True:
            data, _ = s.recvfrom(4096)
            if data[:2] == req[:2]:
                return parse_nbstat(data)
    except (OSError, socket.timeout):
        return None
    finally:
        s.close()


def encode_name(name: str, suffix: int = 0x20) -> bytes:
    """First-level encoding (RFC 1001): 15 characters padded with spaces + suffix, each nibble + 'A'. Returns the 32 bytes."""
    raw = name.upper()[:15].ljust(15).encode("latin-1") + bytes([suffix])
    return bytes(b for c in raw for b in (0x41 + (c >> 4), 0x41 + (c & 0x0F)))


def decode_name(label: str) -> tuple[str, int]:
    """Inverse of encode_name for a 32-character label: (name, suffix). Raises ValueError on anything else."""
    if len(label) != 32 or any(not ("A" <= ch <= "P") for ch in label.upper()):
        raise ValueError("not an encoded NetBIOS name")
    b = bytes(((ord(label[i].upper()) - 0x41) << 4) | (ord(label[i + 1].upper()) - 0x41) for i in range(0, 32, 2))
    return b[:15].decode("latin-1").rstrip(" \x00"), b[15]


def name_query(name: str, suffix: int = 0x20, tid: Optional[int] = None, broadcast: bool = True) -> bytes:
    tid = tid if tid is not None else int.from_bytes(os.urandom(2), "big")
    flags = 0x0110 if broadcast else 0x0100
    return struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0) + bytes([32]) + encode_name(name, suffix) + bytes([0]) + struct.pack(">HH", 0x20, 1)
