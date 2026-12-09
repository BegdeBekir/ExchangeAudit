"""ExchangeAudit — on-premises Exchange servers seen from the internal network, without credentials.

Finds Exchange front ends (OWA, EWS, Autodiscover, ActiveSync, MAPI, RPC over HTTP), reads the exact build from the
places Exchange publishes it, and judges it: end of support, the ProxyLogon / ProxyShell / ProxyNotShell fix levels,
Extended Protection defaults. Also lists the endpoints that still accept Basic authentication (password spraying with
no lockout-friendly throttling) and what Exchange leaks: internal IP addresses, server names, the AD domain."""
from __future__ import annotations

import asyncio
import functools
import ipaddress
import re
import socket
from datetime import date

from . import __version__
from . import _core as core
from . import _http as http
from . import _ntlminfo as ni

ENDPOINTS = [("owa", "/owa/"), ("ews", "/EWS/Exchange.asmx"), ("autodiscover", "/autodiscover/autodiscover.xml"),
             ("activesync", "/Microsoft-Server-ActiveSync"), ("mapi", "/mapi/nspi/"), ("rpc", "/rpc/rpcproxy.dll"),
             ("oab", "/OAB/"), ("ecp", "/ecp/"), ("powershell", "/PowerShell/")]
EXPORT_TOOL = "/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application"
LEAK_HEADERS = ("x-feserver", "x-beserver", "x-calculatedbetarget", "x-diaginfo", "x-targetbeserver")

PRODUCTS = {(15, 0): ("Exchange Server 2013", date(2023, 4, 11)), (15, 1): ("Exchange Server 2016", date(2025, 10, 14)),
            (15, 2): ("Exchange Server 2019", date(2025, 10, 14))}
SE_FIRST_CU = 2562      # Exchange Server Subscription Edition RTM: 15.2.2562.x

# fixed builds per cumulative update: {(major, minor, cu): first fixed revision}; 0 = the whole CU carries the fix.
# From Microsoft's "Exchange Server build numbers" table (the security updates of March 2021, May 2021, November 2022).
VULNS = [
    ("exchange-proxylogon", "ProxyLogon (CVE-2021-26855 / 26857 / 26858 / 27065)",
     "pre-authentication SSRF chained to code execution as SYSTEM: the March 2021 mass-exploitation bug",
     {(15, 2, 858): 0, (15, 2, 792): 10, (15, 2, 721): 13, (15, 1, 2242): 0, (15, 1, 2176): 9, (15, 1, 2106): 13, (15, 0, 1497): 12}),
    ("exchange-proxyshell", "ProxyShell (CVE-2021-34473 / 34523 / 31207)",
     "pre-authentication path confusion to the Exchange PowerShell back end, then code execution as SYSTEM",
     {(15, 2, 922): 0, (15, 2, 858): 12, (15, 2, 792): 15, (15, 1, 2308): 0, (15, 1, 2242): 10, (15, 1, 2176): 14, (15, 0, 1497): 18}),
    ("exchange-proxynotshell", "ProxyNotShell (CVE-2022-41040 / 41082)",
     "SSRF to the PowerShell back end with any mailbox account, then code execution as SYSTEM",
     {(15, 2, 1258): 0, (15, 2, 1118): 20, (15, 2, 986): 36, (15, 1, 2507): 16, (15, 1, 2375): 37, (15, 0, 1497): 44}),
]
EP_DEFAULT = (15, 2, 1544)   # Exchange 2019 CU14 (February 2024) turns Extended Protection on by default


def parse_build(text: str):
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def affected(build: tuple, fixed: dict):
    """True / False, or None when the CU is affected but the revision (security update level) is not known."""
    branch = [k for k in fixed if k[:2] == build[:2]]
    if not branch:
        return False
    cu = build[:3]
    if cu in fixed:
        if fixed[cu] == 0:
            return False
        return None if len(build) < 4 else build[3] < fixed[cu]
    return cu[2] < max(k[2] for k in branch)


def product(build: tuple):
    name, eol = PRODUCTS.get(build[:2], ("Exchange %d.%d" % build[:2], None))
    if build[:2] == (15, 2) and build[2] >= SE_FIRST_CU:
        return "Exchange Server Subscription Edition", None
    return name, eol


def raw_get(host: str, port: int, tls: bool, path: str, timeout: float) -> http.Response:
    """HTTP/1.0 without a Host header: Exchange (IIS) then fills redirects and realms with its own address."""
    raw = socket.create_connection((host, port), timeout=timeout)
    s = http.insecure_context().wrap_socket(raw, server_hostname=host) if tls else raw
    try:
        s.settimeout(timeout)
        s.sendall(("GET %s HTTP/1.0\r\nUser-Agent: %s\r\n\r\n" % (path, http.UA)).encode())
        data = b""
        while len(data) < 65536:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        return http.parse(data)
    finally:
        s.close()


def private_ips(text: str, target: str) -> list:
    out = []
    for m in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", text):
        try:
            ip = ipaddress.ip_address(m)
        except ValueError:
            continue
        if ip.is_private and m != target and m not in out:
            out.append(m)
    return out


def probe(host: str, port: int, tls: bool, args) -> dict | None:
    t = args.timeout

    def get(path, **kw):
        try:
            return http.request(host, port, path, tls=tls, timeout=t, **kw)
        except (OSError, ValueError):
            return None
    logon = get("/owa/auth/logon.aspx?replaceCurrent=1&url=/owa/")
    ews = get("/EWS/Exchange.asmx")
    owa = get("/owa/")
    seen = [r for r in (logon, ews, owa) if r]
    if not seen:
        return None
    exchange = any(r.header("x-owa-version") or r.header("x-feserver") for r in seen) \
        or (logon and logon.status == 200 and "/owa/auth/" in logon.text) \
        or (owa and "/owa/auth/logon.aspx" in owa.header("location").lower())
    if not exchange:
        return None
    row = {"host": host, "port": port, "scheme": "https" if tls else "http", "product": "", "build": "", "build_source": "",
           "support_ends": "", "basic_auth": [], "endpoints": {}, "leaks": {}, "ntlm": {}}
    # the build: X-OWA-Version and the export-tool manifest carry all four parts, the logon page three
    builds = []
    for r in seen:
        if r.header("x-owa-version"):
            builds.append((parse_build(r.header("x-owa-version")), "X-OWA-Version header"))
    tool = get(EXPORT_TOOL)
    if tool and tool.status == 200:
        m = re.search(r'assemblyIdentity[^>]*version="([\d.]+)"', tool.text)
        if m:
            builds.append((parse_build(m.group(1)), "eDiscovery export tool manifest"))
    if logon and logon.status == 200:
        m = re.search(r"/owa/(?:auth/)?(\d+\.\d+\.\d+(?:\.\d+)?)/", logon.text)
        if m:
            builds.append((parse_build(m.group(1)), "OWA logon page"))
    builds = [b for b in builds if b[0]]
    if builds:
        b, src = max(builds, key=lambda x: len(x[0]))
        name, eol = product(b)
        row.update(build=".".join(map(str, b)), build_source=src, product=name, support_ends=eol.isoformat() if eol else "")
        row["_build"] = b
    for r in seen:
        for h in LEAK_HEADERS:
            if r.header(h):
                row["leaks"][h] = r.header(h)
    # endpoints and their authentication schemes
    for name, path in ENDPOINTS:
        r = ews if name == "ews" else owa if name == "owa" else get(path)
        if not r or r.status == 404:
            continue
        row["endpoints"][name] = "%d %s" % (r.status, "/".join(r.auth_schemes)) if r.auth_schemes else str(r.status)
        if "basic" in [s.lower() for s in r.auth_schemes]:
            row["basic_auth"].append(name)
        for h in LEAK_HEADERS:
            if r.header(h):
                row["leaks"][h] = r.header(h)
    # internal addresses in Host-less replies
    ips = []
    for path in ("/owa/", "/autodiscover/autodiscover.xml", "/ecp/", "/EWS/Exchange.asmx"):
        try:
            r = raw_get(host, port, tls, path, t)
        except (OSError, ValueError):
            continue
        blob = " ".join([r.header("location"), r.header("content-location")] + r.all("www-authenticate"))
        for ip in private_ips(blob, host):
            if ip not in ips:
                ips.append(ip)
    if ips:
        row["leaks"]["internal_ip"] = ", ".join(ips)
    chal, path = ni.via_http(host, port, tls, t, ("/EWS/Exchange.asmx", "/autodiscover/autodiscover.xml", "/rpc/rpcproxy.dll", "/mapi/nspi/"))
    if chal:
        d = chal.as_dict()
        row["ntlm"] = {"name": d["dns_name"] or d["netbios_name"], "domain": d["dns_domain"] or d["netbios_domain"],
                       "netbios_domain": d["netbios_domain"], "path": path}
    return row


async def check_host(target, args) -> list:
    tls = target.port in http.TLS_PORTS or target.port == 444 or "https" in target.service or "ssl" in target.service
    r = await asyncio.to_thread(probe, target.host, target.port, tls, args)
    return [r] if r else []


def findings_for(row: dict, today: date) -> list[core.Finding]:
    out, host, port = [], row["host"], row["port"]
    b = row.pop("_build", None)
    if b:
        name, eol = product(b)
        if eol and eol <= today:
            out.append(core.Finding(host, port, "exchange-end-of-life", "%s is out of support (since %s)" % (name, eol.isoformat()),
                                    "critical" if b[:2] == (15, 0) else "high",
                                    "Build %s (%s). Microsoft no longer ships security updates for %s: every Exchange "
                                    "vulnerability published after %s stays open, and Exchange is one of the most attacked "
                                    "on-premises products." % (row["build"], row["build_source"], name, eol.isoformat()),
                                    {"build": row["build"], "source": row["build_source"]},
                                    "Move to Exchange Server Subscription Edition (in-place from 2019 CU14/CU15) or to Exchange "
                                    "Online; until then keep the last security update installed and limit who reaches the server."))
        for check, title, what, fixed in VULNS:
            v = affected(b, fixed)
            if v:
                out.append(core.Finding(host, port, check, "%s: build %s is not patched" % (title, row["build"]), "critical",
                                        "Exchange build %s (%s) predates the fix for %s — %s. Read from the build number; the "
                                        "Exchange Health Checker on the server confirms the installed updates." % (
                                            row["build"], row["build_source"], title, what),
                                        {"build": row["build"], "fixed_in": ", ".join("%d.%d.%d.%d" % (k + (r,)) for k, r in sorted(fixed.items()) if k[:2] == b[:2])},
                                        "Install the latest cumulative and security update for this Exchange version."))
            elif v is None:
                row.setdefault("note", []).append("%s: security update level not visible (only %s)" % (title.split(" ")[0], row["build"]))
        if b[:2] in ((15, 0), (15, 1)) or (b[:2] == (15, 2) and b[2] < EP_DEFAULT[2]):
            out.append(core.Finding(host, port, "exchange-extended-protection", "Extended Protection is not on by default for build %s" % row["build"], "medium",
                                    "Exchange 2019 CU14 turned Extended Protection (channel binding for NTLM over TLS) on by default; "
                                    "older builds rely on the administrator having enabled it. Without it, NTLM authentication "
                                    "relayed to EWS / OWA / ECP gives the attacker the victim's mailbox (CVE-2024-21410).",
                                    {"build": row["build"]},
                                    "Run ExchangeExtendedProtectionManagement.ps1 (or update to CU14+) and confirm with the Health Checker."))
    if row["basic_auth"]:
        out.append(core.Finding(host, port, "exchange-basic-auth", "Basic authentication offered on %s" % ", ".join(row["basic_auth"]),
                                "high" if row["scheme"] == "http" else "medium",
                                "These Exchange endpoints accept a user name and password in the Authorization header. Password "
                                "spraying against them is fast, is not blocked by Smart Lockout as on Exchange Online, and works "
                                "without the NTLM round trips; %s" % ("over plain HTTP the password travels in clear text." if row["scheme"] == "http"
                                                                     else "a single good guess opens the mailbox."),
                                {"endpoints": row["basic_auth"]},
                                "Disable Basic authentication on the virtual directories (Set-WebServicesVirtualDirectory "
                                "-BasicAuthentication $false and the same for Autodiscover, ActiveSync, OAB, Outlook Anywhere); "
                                "use Modern Authentication (OAuth / ADFS) instead."))
    if row["leaks"]:
        out.append(core.Finding(host, port, "exchange-information-leak", "Exchange discloses internal addresses and server names", "low",
                                "Unauthenticated replies reveal: %s." % "; ".join("%s %s" % (k, v) for k, v in row["leaks"].items()),
                                dict(row["leaks"]), "Set the external / internal URLs on every virtual directory and strip the "
                                "X-FEServer / X-BEServer headers at the load balancer or with URL Rewrite."))
    if isinstance(row.get("note"), list):
        row["note"] = "; ".join(row["note"])
    return out


def dedupe(rows: list, today: date) -> list:
    """One Exchange answering on several ports is one server: its build, support and leak findings are reported once
    (HTTPS port first); Basic authentication stays per port, since plain HTTP is the worse case."""
    out, seen = [], set()
    for r in sorted(rows, key=lambda r: (r["host"], r["scheme"] != "https", r["port"])):
        for f in findings_for(r, today):
            key = (f.host, f.check)
            if f.check != "exchange-basic-auth" and key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


def flat(row: dict) -> dict:
    r = dict(row)
    r["basic_auth"] = ", ".join(row["basic_auth"])
    r["domain"] = row["ntlm"].get("domain", "")
    r["name"] = row["ntlm"].get("name", "") or row["leaks"].get("x-feserver", "")
    return r


async def run(args) -> int:
    today = date.fromisoformat(args.date) if args.date else date.today()
    ports = core.parse_ports(args.ports) if args.ports else [443]
    targets = core.with_ports(core.build_targets(args, services=("https", "http", "ssl/http", "https-alt"), ports=(443, 80, 444)),
                              ports, core.parse_ports(args.ports) if args.ports else None)
    report = core.Report("exchangeaudit", __version__, targets=len(targets))
    core.info("exchangeaudit: %d host(s)" % len(targets), args.quiet)
    found = await core.run_all(targets, functools.partial(check_host, args=args), args.concurrency, args.rate, not args.quiet, "exchange")
    rows = [r for rs in found if rs for r in rs]
    report.findings.extend(dedupe(rows, today))
    report.results = [flat(r) for r in sorted(rows, key=lambda r: (r["host"], r["port"]))]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("name", "NAME"), ("domain", "DOMAIN"), ("product", "PRODUCT"), ("build", "BUILD"),
           ("support_ends", "SUPPORT ENDS"), ("basic_auth", "BASIC AUTH")]


def parser():
    p = core.base_parser("exchangeaudit", "Find on-premises Exchange servers and judge them without credentials: exact build, end of "
                         "support, ProxyLogon / ProxyShell / ProxyNotShell fix level, Extended Protection, Basic "
                         "authentication and information leaks.", __version__,
                         epilog="examples:\n  exchangeaudit mail.corp.local\n  exchangeaudit --from webinventory.json -o exchange.json\n"
                                "  exchangeaudit 10.0.0.0/24 -p 443,444")
    g = p.add_argument_group("checks")
    g.add_argument("-p", "--ports", help="HTTPS / HTTP ports to try (default 443)")
    g.add_argument("--date", help="judge end of support as of this date (YYYY-MM-DD), default today")
    p.set_defaults(concurrency=16, timeout=6.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
