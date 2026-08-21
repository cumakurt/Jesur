"""Persistent cache safety tests."""

import stat

from jesur.utils.cache import CacheManager


def test_geo_cache_roundtrip_is_owner_only(tmp_path):
    manager = CacheManager()
    cache_path = tmp_path / "geo.json"
    manager.geo_ip_cache_file = str(cache_path)

    manager.save_geo_ip_cache({"US": ["192.0.2.0/24"]})

    assert manager.load_geo_ip_cache() == {"US": ["192.0.2.0/24"]}
    assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600


def test_geo_cache_rejects_non_mapping_json(tmp_path):
    manager = CacheManager()
    cache_path = tmp_path / "geo.json"
    cache_path.write_text("[]", encoding="utf-8")
    manager.geo_ip_cache_file = str(cache_path)

    assert manager.load_geo_ip_cache() == {}


def test_geo_cache_can_be_cleared_idempotently(tmp_path):
    manager = CacheManager()
    cache_path = tmp_path / "geo.json"
    cache_path.write_text("{}", encoding="utf-8")
    manager.geo_ip_cache_file = str(cache_path)

    assert manager.clear_geo_ip_cache() is True
    assert manager.clear_geo_ip_cache() is False
