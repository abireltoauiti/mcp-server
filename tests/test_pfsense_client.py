import asyncio

import httpx
import pytest

from pfsense_client import (
    PfSenseAliasNotFound, PfSenseAuthError, PfSenseClient, PfSenseUnavailable,
)

ALIAS = "MCP_BLOCKED_IPS"
KEY = "secret-pfsense-key"


def run(coro):
    return asyncio.run(coro)


def make_client(handler):
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return PfSenseClient("https://192.168.10.1", KEY, http)


def test_block_new_ip_adds_and_applies():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, str(req.url)))
        if req.method == "GET":
            return httpx.Response(200, json={"data": [
                {"id": 3, "name": ALIAS, "type": "host", "address": ["5.5.5.5"], "descr": "x", "detail": []}
            ]})
        if req.method == "PUT":
            body = req.read()
            import json
            payload = json.loads(body)
            assert payload[0]["id"] == 3
            assert "1.24.16.39" in payload[0]["address"]
            return httpx.Response(200, json={"code": 200})
        if req.method == "POST":
            return httpx.Response(200, json={"code": 200})
        raise AssertionError(req.method)

    client = make_client(handler)
    result = run(client.block_ip("1.24.16.39", ALIAS))
    assert result.already_present is False
    assert result.applied is True
    assert result.total_in_alias == 2
    methods = [c[0] for c in calls]
    assert methods == ["GET", "PUT", "POST"]
    assert KEY not in repr(result)


def test_block_already_present_ip_is_noop():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET":
            return httpx.Response(200, json={"data": [
                {"id": 3, "name": ALIAS, "address": ["1.24.16.39"], "type": "host"}
            ]})
        raise AssertionError("ne doit jamais appeler PUT/POST si l'IP est déjà bloquée")

    client = make_client(handler)
    result = run(client.block_ip("1.24.16.39", ALIAS))
    assert result.already_present is True and result.applied is False


def test_alias_not_found_raises_clear_error():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": []})

    client = make_client(handler)
    with pytest.raises(PfSenseAliasNotFound):
        run(client.block_ip("1.2.3.4", "DOES_NOT_EXIST"))


def test_auth_error_not_retried_key_not_leaked():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    client = make_client(handler)
    with pytest.raises(PfSenseAuthError) as exc:
        run(client.block_ip("1.2.3.4", ALIAS))
    assert KEY not in str(exc.value)


def test_network_error_is_unavailable():
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("boom", request=req)

    client = make_client(handler)
    with pytest.raises(PfSenseUnavailable):
        run(client.block_ip("1.2.3.4", ALIAS))


def test_missing_api_key_refuses_before_any_call():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, json={"data": []})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client = PfSenseClient("https://192.168.10.1", None, http)
    with pytest.raises(Exception):
        run(client.block_ip("1.2.3.4", ALIAS))
    assert calls == []