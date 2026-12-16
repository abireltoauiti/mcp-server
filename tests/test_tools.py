import asyncio

import httpx
import pytest

import server
from ti_clients import AbuseIPDBClient, Policy, RateLimiter, ThreatIntelService, VirusTotalClient

PUBLIC = "185.220.101.4"


def _text(result) -> str:
    """call_tool renvoie selon la version : liste de contenus ou (contenus, structuré)."""
    content = result[0] if isinstance(result, tuple) else result
    return "".join(getattr(c, "text", "") for c in content)


@pytest.fixture
def svc_calls(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_CACHE_DB", str(tmp_path / "t.db"))
    from config import get_settings
    get_settings.cache_clear()
    server.init_db()
    calls = []

    def handler(req):
        calls.append(str(req.url))
        if "virustotal" in req.url.host:
            return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 70, "undetected": 15}, "country": "RU"}}})
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 40, "totalReports": 3, "numDistinctUsers": 2, "countryCode": "RU"}})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    lim = lambda: RateLimiter(100, 1000)
    server._ti = ThreatIntelService(VirusTotalClient("k1", http, lim(), Policy()), AbuseIPDBClient("k2", http, lim(), Policy()), http)
    return calls


def call(name, args):
    return asyncio.run(server.mcp.call_tool(name, args))


@pytest.mark.parametrize("bad", ["evil.com", "http://169.254.169.254/latest", "8.8.8.8/../x", "999.1.1.1", "", "1.2.3.4 ; ls", "a" * 100])
def test_analyze_ip_rejects_non_ip_inputs(svc_calls, bad):
    with pytest.raises(Exception):
        call("analyze_ip", {"ip": bad})
    assert svc_calls == []  # rien n'est parti vers l'extérieur


@pytest.mark.parametrize("private", ["192.168.10.50", "127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"])
def test_analyze_ip_private_never_leaves_machine(svc_calls, private):
    out = _text(call("analyze_ip", {"ip": private}))
    assert "aucune requête externe" in out and svc_calls == []


def test_analyze_ip_public_then_cached(svc_calls):
    out1 = _text(call("analyze_ip", {"ip": PUBLIC}))
    assert "[API EXTERNE]" in out1 and "SUSPICIOUS" in out1 and len(svc_calls) == 2  # max(40, 2*12=24) -> 40
    out2 = _text(call("analyze_ip", {"ip": PUBLIC}))
    assert "[CACHE SQLITE]" in out2 and len(svc_calls) == 2


def test_analyze_ip_mapped_ipv6_is_normalised(svc_calls):
    out = _text(call("analyze_ip", {"ip": "::ffff:185.220.101.4"}))
    assert "185.220.101.4" in out and any("185.220.101.4" in c for c in svc_calls)


def test_extract_tool_basic_and_no_network(svc_calls):
    text = "C2 hxxp://evil[.]example.org/a.exe from 185.220.101.4 and 192.168.10.100 md5 d41d8cd98f00b204e9800998ecf8427e"
    out = _text(call("extract_iocs_from_text", {"text": text}))
    assert "185.220.101.4" in out and "192.168.10.100" in out and "evil.example.org" in out
    assert "d41d8cd98f00b204e9800998ecf8427e" in out
    assert "<untrusted_siem_data>http://evil.example.org/a.exe</untrusted_siem_data>" in out
    assert "analyze_ip" in out and svc_calls == []
    only_public = _text(call("extract_iocs_from_text", {"text": text, "public_ips_only": True}))
    assert "192.168.10.100" not in only_public


def test_extract_tool_empty_and_limits(svc_calls):
    assert "Aucun IoC" in _text(call("extract_iocs_from_text", {"text": "rien d'intéressant"}))
    with pytest.raises(Exception):
        call("extract_iocs_from_text", {"text": ""})
    with pytest.raises(Exception):
        call("extract_iocs_from_text", {"text": "a" * 50_001})


def test_tools_are_registered_with_schema():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert {"get_and_analyze_alerts", "analyze_ip", "extract_iocs_from_text"} <= set(tools)
    assert tools["analyze_ip"].inputSchema["properties"]["ip"]["maxLength"] == 45
    lv = tools["get_and_analyze_alerts"].inputSchema["properties"]["level"]
    assert lv["minimum"] == 0 and lv["maximum"] == 15


@pytest.mark.parametrize("args", [{"level": 99}, {"level": -1}, {"limit": 500}, {"keyword": "x" * 101}])
def test_alert_tool_rejects_out_of_range_args(svc_calls, args):
    with pytest.raises(Exception):
        call("get_and_analyze_alerts", args)