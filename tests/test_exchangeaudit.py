import argparse
from datetime import date

from exchangeaudit import _http as http
from exchangeaudit import cli

TODAY = date(2026, 12, 9)
PL, PS, PNS = (v[3] for v in cli.VULNS)


def test_parse_build():
    assert cli.parse_build("15.2.1118.7") == (15, 2, 1118, 7)
    assert cli.parse_build("15.1.2507") == (15, 1, 2507)
    assert cli.parse_build("x") is None


def test_affected_table_logic():
    assert cli.affected((15, 2, 1118, 7), PNS) is True
    assert cli.affected((15, 2, 1118, 20), PNS) is False
    assert cli.affected((15, 2, 1118), PNS) is None                 # CU known, security update level not
    assert cli.affected((15, 2, 1258, 12), PNS) is False            # CU13 shipped with the fix
    assert cli.affected((15, 2, 922, 7), PNS) is True               # CU10: out of support before the fix
    assert cli.affected((15, 2, 2562, 17), PNS) is False            # Subscription Edition
    assert cli.affected((15, 1, 2176, 2), PL) is True and cli.affected((15, 1, 2176, 9), PL) is False
    assert cli.affected((15, 0, 1497, 15), PS) is True and cli.affected((15, 0, 1497, 18), PS) is False
    assert cli.affected((15, 0, 1473, 5), PL) is True               # 2013 CU22
    assert cli.affected((14, 3, 513, 0), PL) is False               # Exchange 2010: not in these tables


def test_product_and_support():
    assert cli.product((15, 2, 2562, 17)) == ("Exchange Server Subscription Edition", None)
    assert cli.product((15, 1, 2507, 39))[0] == "Exchange Server 2016"


def test_private_ips():
    assert cli.private_ips("https://192.168.40.15/owa/ realm=10.0.0.5 8.8.8.8 1.2.3.4.5", "10.0.0.5") == ["192.168.40.15"]


def row(build, scheme="https", port=443, basic=(), leaks=None):
    r = {"host": "10.0.0.9", "port": port, "scheme": scheme, "product": "", "build": ".".join(map(str, build)) if build else "",
         "build_source": "X-OWA-Version header", "basic_auth": list(basic), "leaks": leaks or {}, "endpoints": {}, "ntlm": {}}
    if build:
        r["_build"] = build
    return r


def test_findings_old_2016():
    checks = {f.check: f for f in cli.findings_for(row((15, 1, 2176, 2)), TODAY)}
    assert set(checks) == {"exchange-end-of-life", "exchange-proxylogon", "exchange-proxyshell", "exchange-proxynotshell",
                           "exchange-extended-protection"}
    assert checks["exchange-end-of-life"].severity == "high"


def test_findings_2013_critical():
    f = {x.check: x for x in cli.findings_for(row((15, 0, 1497, 48)), TODAY)}
    assert f["exchange-end-of-life"].severity == "critical" and "exchange-proxynotshell" not in f


def test_findings_subscription_edition_clean():
    assert cli.findings_for(row((15, 2, 2562, 17)), TODAY) == []


def test_findings_before_end_of_support():
    assert {f.check for f in cli.findings_for(row((15, 2, 1748, 10)), date(2025, 1, 1))} == set()


def test_unknown_su_goes_to_note():
    r = row((15, 2, 1118))
    f = cli.findings_for(r, TODAY)
    assert "exchange-proxynotshell" not in {x.check for x in f} and "ProxyNotShell" in r["note"]


def test_basic_auth_and_leaks():
    f = {x.check: x for x in cli.findings_for(row(None, "http", 80, ["ews"], {"internal_ip": "192.168.1.5"}), TODAY)}
    assert f["exchange-basic-auth"].severity == "high" and f["exchange-information-leak"].severity == "low"


def test_dedupe_across_ports():
    rows = [row((15, 2, 1118, 7), "http", 80, ["ews"]), row((15, 2, 1118, 7), "https", 443, ["ews"])]
    f = cli.dedupe(rows, TODAY)
    assert [x.port for x in f if x.check == "exchange-proxynotshell"] == [443]
    assert sorted(x.port for x in f if x.check == "exchange-basic-auth") == [80, 443]


# -- the probe -----------------------------------------------------------------------------------------------------

def resp(status, headers=(), body=""):
    return http.Response(status, "", [(k.lower(), v) for k, v in headers], body.encode())


def test_probe(monkeypatch):
    routes = {
        "/owa/auth/logon.aspx": resp(200, [("X-FEServer", "EXCH02")], '<link href="/owa/auth/15.1.2507/themes/x.ico">'),
        "/EWS/Exchange.asmx": resp(401, [("WWW-Authenticate", "Negotiate"), ("WWW-Authenticate", "NTLM"),
                                         ("WWW-Authenticate", 'Basic realm="x"')]),
        "/owa/": resp(302, [("Location", "/owa/auth/logon.aspx?url=x")]),
        cli.EXPORT_TOOL: resp(200, [], '<assemblyIdentity name="x" version="15.1.2507.12" />'),
        "/Microsoft-Server-ActiveSync": resp(401, [("WWW-Authenticate", 'Basic realm="x"')]),
    }
    monkeypatch.setattr(cli.http, "request", lambda h, p, path, **kw: routes.get(path.split("?")[0], resp(404)))
    monkeypatch.setattr(cli, "raw_get", lambda h, p, tls, path, t: resp(302, [("Location", "https://172.16.4.4/owa/")]))
    monkeypatch.setattr(cli.ni, "via_http", lambda *a: (None, ""))
    r = cli.probe("10.0.0.9", 443, True, argparse.Namespace(timeout=1))
    assert r["build"] == "15.1.2507.12" and r["build_source"] == "eDiscovery export tool manifest"
    assert r["basic_auth"] == ["ews", "activesync"] and r["leaks"] == {"x-feserver": "EXCH02", "internal_ip": "172.16.4.4"}
    assert {f.check for f in cli.findings_for(r, TODAY)} >= {"exchange-proxynotshell", "exchange-end-of-life"}


def test_probe_not_exchange(monkeypatch):
    monkeypatch.setattr(cli.http, "request", lambda h, p, path, **kw: resp(200, [("Server", "nginx")], "<html>hi</html>"))
    assert cli.probe("10.0.0.9", 443, True, argparse.Namespace(timeout=1)) is None
