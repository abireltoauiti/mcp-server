import asyncio
from datetime import date, timedelta

import httpx
import pytest

from ti_clients import (
    AbuseIPDBClient, InvalidIndicator, Policy, RateLimiter, ThreatIntelService, TIAuthError,
    TIQuotaExhausted, TIRateLimited, TIUnavailable, VirusTotalClient, parse_ip,
)

VT_KEY, AB_KEY = "vt-secret-KEY-123", "ab-secret-KEY-456"
PUBLIC_IP = "185.220.101.4"

VT_OK = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20},
    "reputation": -12, "country": "RU", "as_owner": "Evil Hosting\nLtd", "asn": 12345}}}
AB_OK = {"data": {
    "ipAddress": PUBLIC_IP, "abuseConfidenceScore": 90, "totalReports": 50, "numDistinctUsers": 10,
    "countryCode": "RU", "usageType": "Data Center/Web Hosting/Transit", "isp": "X", "domain": "x.com",
    "isTor": False, "isWhitelisted": False, "lastReportedAt": "2026-11-01T10:00:00+00:00"}}


class FakeTime:
    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def __call__(self):
        return self.t

    async def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def make_service(handler, *, vt_key=VT_KEY, ab_key=AB_KEY, ft=None, vt_per_min=100):
    ft = ft or FakeTime()
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
    mk = lambda pm, pd: RateLimiter(pm, pd, clock=ft, sleep=ft.sleep)
    pol = Policy(max_retries=2, backoff_base=1.0, max_retry_after=30)
    vt = VirusTotalClient(vt_key, http, mk(vt_per_min, 500), pol, sleep=ft.sleep)
    ab = AbuseIPDBClient(ab_key, http, mk(100, 1000), pol, sleep=ft.sleep)
    return ThreatIntelService(vt, ab, http), ft


def route(vt=None, ab=None, calls=None):
    def handler(req: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(req)
        target = vt if "virustotal" in req.url.host else ab
        return target(req) if callable(target) else target
    return handler


def run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ validation / SSRF
@pytest.mark.parametrize("bad", ["8.8.8.8/../../x", "evil.com", "http://1.2.3.4", "1.2.3.4 ; rm", "", "999.1.1.1"])
def test_parse_ip_rejects_non_ip(bad):
    with pytest.raises(InvalidIndicator):
        parse_ip(bad)


def test_ipv4_mapped_is_normalised():
    assert str(parse_ip("::ffff:8.8.8.8")) == "8.8.8.8"


@pytest.mark.parametrize("ip", ["192.168.10.100", "10.0.0.5", "127.0.0.1", "::1", "169.254.1.1", "100.64.0.1"])
def test_non_public_ip_makes_no_request(ip):
    calls = []
    svc, _ = make_service(route(vt=httpx.Response(500), ab=httpx.Response(500), calls=calls))
    out = run(svc.enrich_ip(ip))
    assert calls == []
    assert out["verdict"] == "not_applicable" and out["cacheable"] is False


# ------------------------------------------------------------------ chemin nominal
def test_happy_path_aggregates_and_sends_keys():
    calls = []
    svc, _ = make_service(route(vt=httpx.Response(200, json=VT_OK), ab=httpx.Response(200, json=AB_OK), calls=calls))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert out["verdict"] == "malicious" and out["score"] == 90  # max(abuse=90, vt=7*12+4=88)
    assert out["cacheable"] is True and out["errors"] == {}
    assert out["sources"]["virustotal"]["malicious"] == 7
    assert out["sources"]["virustotal"]["as_owner"] == "Evil Hosting Ltd"  # contrôle \n neutralisé
    by_host = {c.url.host: c for c in calls}
    assert by_host["www.virustotal.com"].headers["x-apikey"] == VT_KEY
    assert by_host["www.virustotal.com"].url.path == f"/api/v3/ip_addresses/{PUBLIC_IP}"
    assert by_host["api.abuseipdb.com"].headers["Key"] == AB_KEY
    assert by_host["api.abuseipdb.com"].url.params["ipAddress"] == PUBLIC_IP


def test_vt_404_is_not_an_error():
    svc, _ = make_service(route(vt=httpx.Response(404), ab=httpx.Response(200, json={"data": {**AB_OK["data"], "abuseConfidenceScore": 0}})))
    out = run(svc.enrich_ip("8.8.8.8"))
    assert out["sources"]["virustotal"]["found"] is False
    assert out["verdict"] == "clean" and out["score"] == 0 and out["cacheable"] is True


# ------------------------------------------------------------------ erreurs
def test_auth_error_not_retried_not_cached_key_not_leaked():
    calls = []
    svc, _ = make_service(route(vt=httpx.Response(401), ab=httpx.Response(200, json=AB_OK), calls=calls))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert out["errors"] == {"virustotal": "auth_failed"}
    assert out["cacheable"] is False
    assert sum(1 for c in calls if "virustotal" in c.url.host) == 1  # pas de retry sur 401
    assert VT_KEY not in repr(out) and AB_KEY not in repr(out)
    assert out["verdict"] == "malicious"  # AbuseIPDB a quand même répondu


def test_429_with_short_retry_after_is_retried():
    n = {"i": 0}

    def vt(req):
        n["i"] += 1
        return httpx.Response(429, headers={"Retry-After": "2"}) if n["i"] == 1 else httpx.Response(200, json=VT_OK)

    svc, ft = make_service(route(vt=vt, ab=httpx.Response(200, json=AB_OK)))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert n["i"] == 2 and out["errors"] == {}
    assert 2.0 in ft.sleeps


def test_429_with_huge_retry_after_fails_fast():
    n = {"i": 0}

    def ab(req):
        n["i"] += 1
        return httpx.Response(429, headers={"Retry-After": "3600"})

    svc, ft = make_service(route(vt=httpx.Response(200, json=VT_OK), ab=ab))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert n["i"] == 1 and out["errors"] == {"abuseipdb": "rate_limited"}
    assert 3600.0 not in ft.sleeps
    assert out["cacheable"] is False and out["verdict"] == "malicious"  # VT seul : 7*12 + 1*4 = 88


def test_5xx_retried_with_backoff_then_succeeds():
    n = {"i": 0}

    def vt(req):
        n["i"] += 1
        return httpx.Response(503) if n["i"] < 3 else httpx.Response(200, json=VT_OK)

    svc, ft = make_service(route(vt=vt, ab=httpx.Response(200, json=AB_OK)))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert n["i"] == 3 and out["errors"] == {}
    assert ft.sleeps[:2] == [1.0, 2.0]


def test_persistent_5xx_gives_unavailable():
    n = {"i": 0}

    def vt(req):
        n["i"] += 1
        return httpx.Response(500)

    svc, _ = make_service(route(vt=vt, ab=httpx.Response(200, json=AB_OK)))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert n["i"] == 3 and out["errors"] == {"virustotal": "unavailable"}


def test_network_error_is_handled():
    def vt(req):
        raise httpx.ConnectTimeout("boom", request=req)

    svc, _ = make_service(route(vt=vt, ab=httpx.Response(200, json=AB_OK)))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert out["errors"] == {"virustotal": "unavailable"}


def test_garbage_json_is_bad_response():
    svc, _ = make_service(route(vt=httpx.Response(200, text="<html>"), ab=httpx.Response(200, json={"data": {}})))
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert out["errors"] == {"virustotal": "bad_response", "abuseipdb": "bad_response"}
    assert out["verdict"] == "unknown" and out["score"] is None and out["cacheable"] is False


def test_missing_key_is_skipped_but_other_source_still_cacheable():
    calls = []
    svc, _ = make_service(route(vt=httpx.Response(200, json=VT_OK), ab=httpx.Response(200, json=AB_OK), calls=calls), vt_key=None)
    out = run(svc.enrich_ip(PUBLIC_IP))
    assert out["errors"] == {"virustotal": "not_configured"}
    assert out["cacheable"] is True
    assert all("virustotal" not in c.url.host for c in calls)


# ------------------------------------------------------------------ limiteur
def test_rate_limiter_sliding_window_waits():
    ft = FakeTime()
    rl = RateLimiter(4, None, clock=ft, sleep=ft.sleep, max_wait=60)

    async def go():
        for _ in range(5):
            await rl.acquire()

    run(go())
    assert len(ft.sleeps) == 1 and 59 < ft.sleeps[0] <= 60  # la 5e requête attend la fin de la minute


def test_rate_limiter_refuses_long_waits():
    ft = FakeTime()
    rl = RateLimiter(1, None, clock=ft, sleep=ft.sleep, max_wait=30)

    async def go():
        await rl.acquire()
        await rl.acquire()

    with pytest.raises(TIRateLimited):
        run(go())


def test_rate_limiter_daily_quota_and_reset():
    ft = FakeTime()
    day = {"d": date(2026, 11, 11)}
    rl = RateLimiter(100, 2, clock=ft, sleep=ft.sleep, today=lambda: day["d"])

    async def go():
        await rl.acquire(); await rl.acquire()
        with pytest.raises(TIQuotaExhausted):
            await rl.acquire()
        day["d"] += timedelta(days=1)
        await rl.acquire()  # nouveau jour : OK

    run(go())