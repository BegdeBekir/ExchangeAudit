"""NTLM information disclosure by design: the first leg of an NTLM handshake (no credentials) makes a Windows host
reveal its NetBIOS / DNS names, domain, forest and OS build. Supported over SMB, RDP (CredSSP / NLA) and HTTP
(WinRM, IIS, Exchange)."""
from __future__ import annotations

import base64
import socket
import ssl
from typing import Optional

from . import _ntlm as ntlm
from . import _services as svc
from . import _smb as smb


def _insecure_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def via_smb(host: str, port: int = 445, timeout: float = 5.0) -> Optional[ntlm.Challenge]:
    try:
        with smb.SMB2(host, port, timeout) as c:
            c.negotiate([0x0202, 0x0210])
            return c.challenge_only()
    except (smb.SMBError, OSError, ConnectionError, ValueError):
        return None


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(t: int, v: bytes) -> bytes:
    return bytes([t]) + _der_len(len(v)) + v


def ts_request(ntlm_msg: bytes, version: int = 6) -> bytes:
    nego = _tlv(0x30, _tlv(0x30, _tlv(0xA0, _tlv(0x04, ntlm_msg))))
    return _tlv(0x30, _tlv(0xA0, _tlv(0x02, bytes([version]))) + _tlv(0xA1, nego))


def via_rdp(host: str, port: int = 3389, timeout: float = 5.0) -> tuple[Optional[ntlm.Challenge], Optional[int]]:
    """Returns (challenge, selected security protocol). The challenge is only available when NLA (CredSSP) is offered."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None, None
    sock.settimeout(timeout)
    try:
        sock.sendall(svc.rdp_request(0x03))
        data = sock.recv(1024)
        neg = svc.parse_rdp_neg(data)
        if not neg or neg["selected"] not in (2, 8):
            return None, neg["selected"] if neg else None
        tls = _insecure_ctx().wrap_socket(sock, server_hostname=host)
        tls.sendall(ts_request(ntlm.negotiate()))
        resp = b""
        while ntlm.SIGNATURE not in resp and len(resp) < 65536:
            chunk = tls.recv(8192)
            if not chunk:
                break
            resp += chunk
            if ntlm.SIGNATURE in resp and len(resp) > resp.find(ntlm.SIGNATURE) + 56:
                break
        try:
            return ntlm.parse_challenge(resp), neg["selected"]
        except ValueError:
            return None, neg["selected"]
    except (OSError, ssl.SSLError, ConnectionError):
        return None, None
    finally:
        try:
            sock.close()
        except OSError:
            pass


HTTP_PATHS = ("/wsman", "/", "/EWS/Exchange.asmx", "/autodiscover/autodiscover.xml", "/rpc/", "/Microsoft-Server-ActiveSync")


def via_http(host: str, port: int, tls: bool, timeout: float = 5.0, paths=HTTP_PATHS) -> tuple[Optional[ntlm.Challenge], str]:
    """Sends an NTLM NEGOTIATE in the Authorization header; returns (challenge, path) for the first path that answers."""
    token = base64.b64encode(ntlm.negotiate()).decode()
    for path in paths:
        try:
            raw = socket.create_connection((host, port), timeout=timeout)
        except OSError:
            return None, ""
        try:
            s = _insecure_ctx().wrap_socket(raw, server_hostname=host) if tls else raw
            s.settimeout(timeout)
            req = ("POST %s HTTP/1.1\r\nHost: %s\r\nAuthorization: NTLM %s\r\nContent-Length: 0\r\nUser-Agent: Mozilla/5.0\r\n"
                   "Connection: close\r\n\r\n" % (path, host, token)).encode()
            s.sendall(req)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
            head = data.split(b"\r\n\r\n")[0].decode("latin-1", "replace")
            for ln in head.split("\r\n"):
                if ln.lower().startswith("www-authenticate:") and "ntlm " in ln.lower() or ln.lower().startswith("www-authenticate: negotiate t"):
                    val = ln.split(":", 1)[1].strip().split(" ", 1)
                    if len(val) == 2:
                        try:
                            return ntlm.parse_challenge(base64.b64decode(val[1].split(",")[0].strip())), path
                        except (ValueError, base64.binascii.Error):
                            continue
        except (OSError, ssl.SSLError, ConnectionError):
            continue
        finally:
            try:
                raw.close()
            except OSError:
                pass
    return None, ""
