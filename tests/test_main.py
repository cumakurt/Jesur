"""Tests for jesur.main helpers and configuration validation."""
import ipaddress
import subprocess
import sys
import pytest
from pathlib import Path

from jesur.main import (
    validate_config,
    _parse_network_token,
    _estimate_host_count,
    _parse_exclude_network_line,
    _collapse_networks,
    load_exclude_ips,
    load_config,
    safe_output_name,
    str_to_bool,
    DEFAULT_ADMIN_SHARES,
)


def test_validate_config_accepts_minimal():
    validate_config({})


def test_validate_config_rejects_bad_output_dir_type():
    with pytest.raises(ValueError, match="output_dir"):
        validate_config({"output_dir": 123})


def test_parse_network_token_ipv4():
    net = _parse_network_token("192.168.0.0/24")
    assert net == ipaddress.ip_network("192.168.0.0/24")
    assert _estimate_host_count(net) == 254


def test_estimate_host_count_ipv4_point_to_point_and_single_host():
    assert _estimate_host_count(ipaddress.ip_network("192.168.0.0/31")) == 2
    assert _estimate_host_count(ipaddress.ip_network("192.168.0.1/32")) == 1


def test_parse_network_token_ipv6_requires_reasonable_prefix():
    with pytest.raises(ValueError, match="too broad"):
        _parse_network_token("2001:db8::/64")


def test_parse_network_token_ipv6_allowed():
    net = _parse_network_token("2001:db8::/120")
    assert isinstance(net, ipaddress.IPv6Network)
    assert _estimate_host_count(net) == 255


def test_estimate_host_count_ipv6_point_to_point_and_single_host():
    assert _estimate_host_count(ipaddress.ip_network("2001:db8::/127")) == 2
    assert _estimate_host_count(ipaddress.ip_network("2001:db8::1/128")) == 1


def test_collapse_networks_removes_duplicates_and_overlaps():
    networks = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("192.0.2.0/25"),
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("2001:db8::/127"),
        ipaddress.ip_network("2001:db8::/128"),
    ]
    assert _collapse_networks(networks) == [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("2001:db8::/127"),
    ]


def test_exclude_line_allows_broad_ipv6():
    net = _parse_exclude_network_line("fe80::/10")
    assert isinstance(net, ipaddress.IPv6Network)
    assert net.prefixlen == 10


def test_safe_output_name_blocks_path_traversal():
    assert safe_output_name("../evil/report") == "report"
    assert safe_output_name("..\\..\\weird name") == "weird_name"


def test_load_config_rejects_invalid_integer_values(tmp_path: Path):
    cfg = tmp_path / "jesur.conf"
    cfg.write_text("[scan]\nthreads=abc\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid integer value for 'threads'"):
        load_config(str(cfg))


def test_load_config_allows_missing_optional_sections(tmp_path: Path):
    cfg = tmp_path / "jesur.conf"
    cfg.write_text("[output]\nquiet=true\n", encoding="utf-8")

    loaded = load_config(str(cfg))

    assert loaded["quiet"] is True
    assert loaded["threads"] is None
    assert loaded["per_host_workers"] == 4


def test_load_config_supports_per_host_workers(tmp_path: Path):
    cfg = tmp_path / "jesur.conf"
    cfg.write_text("[scan]\nper_host_workers=7\n", encoding="utf-8")

    loaded = load_config(str(cfg))
    validate_config(loaded)

    assert loaded["per_host_workers"] == 7


@pytest.mark.parametrize("value", [0, 17, "4"])
def test_validate_config_rejects_invalid_per_host_workers(value):
    with pytest.raises(ValueError, match="per_host_workers"):
        validate_config({"per_host_workers": value})


def test_load_config_preserves_percent_in_credentials(tmp_path: Path):
    cfg = tmp_path / "jesur.conf"
    cfg.write_text("[auth]\npassword=pass%word\n", encoding="utf-8")
    assert load_config(str(cfg))["password"] == "pass%word"


def test_load_config_supports_safety_and_continuity_options(tmp_path: Path):
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text('{"schema_version": 1}', encoding="utf-8")
    cfg = tmp_path / "jesur.conf"
    cfg.write_text(
        "\n".join(
            [
                "[scan]",
                "max_hosts=25",
                "max_duration=120",
                "resume=true",
                "geo_cache_ttl=60",
                "[filters]",
                f"patterns_file={pattern_file}",
                "scan_archives=true",
                "archive_max_depth=2",
                "[output]",
                "download_policy=none",
                "max_total_read_bytes=4096",
                "evidence_manifest=false",
                "[logging]",
                "json=true",
            ]
        ),
        encoding="utf-8",
    )

    loaded = load_config(str(cfg))
    validate_config(loaded)

    assert loaded["max_hosts"] == 25
    assert loaded["resume"] is True
    assert loaded["scan_archives"] is True
    assert loaded["download_policy"] == "none"
    assert loaded["no_evidence_manifest"] is True
    assert loaded["log_json"] is True


def test_missing_exclude_file_is_not_silently_ignored(tmp_path: Path):
    missing = tmp_path / "missing.txt"
    with pytest.raises(ValueError, match="Cannot read exclude file"):
        load_exclude_ips(str(missing))


def test_config_boolean_parser_rejects_typos():
    assert str_to_bool("yes") is True
    assert str_to_bool("off") is False
    with pytest.raises(ValueError, match="Invalid boolean value"):
        str_to_bool("treu")


def test_default_admin_exclusions_do_not_hide_regular_users_share():
    assert "USERS" not in DEFAULT_ADMIN_SHARES
    assert all(name.endswith("$") for name in DEFAULT_ADMIN_SHARES)


def test_cli_overrides_are_validated_before_scan():
    completed = subprocess.run(
        [sys.executable, "-m", "jesur.main", "127.0.0.1", "--threads", "0"],
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 2
    assert "threads must be an integer between 1" in completed.stderr


def test_cli_validates_custom_patterns_without_scan(tmp_path: Path):
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        '{"schema_version":1,"patterns":{"internal":"secret"}}',
        encoding="utf-8",
    )

    completed = subprocess.run(
        [sys.executable, "-m", "jesur.main", "--validate-patterns", str(pattern_file)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0
    assert "Pattern file is valid (schema 1, 1 custom patterns)." in completed.stdout
