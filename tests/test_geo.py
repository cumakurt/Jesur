"""RIPEstat response validation and geo-cache tests."""

import ipaddress

from jesur.utils import geo


def test_geo_fetch_uses_query_params_and_caches_valid_ipv4(monkeypatch):
    saved = {}

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "status": "ok",
                "data": {"resources": {"ipv4": ["192.0.2.1", "198.51.100.0/24"]}},
            }

    def fake_get(url, **kwargs):
        assert "?" not in url
        assert kwargs["params"] == {"resource": "TR"}
        assert kwargs["timeout"] == 30
        return Response()

    monkeypatch.setattr(geo.cache_manager, "load_geo_ip_cache", lambda: {})
    monkeypatch.setattr(geo.cache_manager, "save_geo_ip_cache", lambda data: saved.update(data))
    monkeypatch.setattr(geo.requests, "get", fake_get)

    networks = geo.get_country_ip_ranges("tr")

    assert networks == [
        ipaddress.ip_network("192.0.2.1/32"),
        ipaddress.ip_network("198.51.100.0/24"),
    ]
    assert saved["TR"]["ranges"] == ["192.0.2.1/32", "198.51.100.0/24"]
    assert isinstance(saved["TR"]["updated_at"], float)


def test_geo_rejects_invalid_country_without_network_request(monkeypatch):
    monkeypatch.setattr(
        geo.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected request")),
    )
    assert geo.get_country_ip_ranges("TR&debug=1") == []


def test_geo_uses_valid_cached_ranges(monkeypatch):
    monkeypatch.setattr(
        geo.cache_manager,
        "load_geo_ip_cache",
        lambda: {"US": ["203.0.113.0/24", "invalid", 42]},
    )
    monkeypatch.setattr(
        geo.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected request")),
    )

    assert geo.get_country_ip_ranges("US") == [ipaddress.ip_network("203.0.113.0/24")]


def test_geo_refreshes_expired_cache(monkeypatch):
    saved = {}

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "status": "ok",
                "data": {"resources": {"ipv4": ["198.51.100.0/24"]}},
            }

    monkeypatch.setattr(
        geo.cache_manager,
        "load_geo_ip_cache",
        lambda: {"US": {"updated_at": 1.0, "ranges": ["203.0.113.0/24"]}},
    )
    monkeypatch.setattr(geo.cache_manager, "save_geo_ip_cache", lambda value: saved.update(value))
    monkeypatch.setattr(geo.requests, "get", lambda *args, **kwargs: Response())
    monkeypatch.setattr(geo.time, "time", lambda: 1000.0)

    assert geo.get_country_ip_ranges("US", cache_ttl_seconds=10) == [
        ipaddress.ip_network("198.51.100.0/24")
    ]
    assert saved["US"]["ranges"] == ["198.51.100.0/24"]


def test_geo_uses_stale_cache_when_refresh_fails(monkeypatch):
    monkeypatch.setattr(
        geo.cache_manager,
        "load_geo_ip_cache",
        lambda: {"US": {"updated_at": 1.0, "ranges": ["203.0.113.0/24"]}},
    )
    monkeypatch.setattr(geo.time, "time", lambda: 1000.0)
    monkeypatch.setattr(
        geo.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(geo.requests.ConnectionError("offline")),
    )

    assert geo.get_country_ip_ranges("US", cache_ttl_seconds=10) == [
        ipaddress.ip_network("203.0.113.0/24")
    ]
