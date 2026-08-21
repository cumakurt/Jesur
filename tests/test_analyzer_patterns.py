"""Content pattern detection (defaults + patterns.json)."""
import io
import json
import sys
import zipfile
from types import SimpleNamespace

import pytest

from jesur.core import analyzer


def test_pattern_config_rejects_invalid_shape():
    with pytest.raises(ValueError, match="JSON object"):
        analyzer._normalize_pattern_config([])


def test_pattern_config_keeps_valid_regexes_and_skips_invalid_ones():
    normalized = analyzer._normalize_pattern_config(
        {
            "patterns": {"valid": r"secret=\w+", "broken": "["},
            "false_positives": [r"example", "("],
            "security_keywords": "[",
        }
    )

    assert normalized == {
        "schema_version": 1,
        "patterns": {"valid": r"secret=\w+"},
        "false_positives": [r"example"],
        "security_keywords": "",
    }


def test_custom_pattern_file_validation_is_strict(tmp_path):
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "patterns": {"valid": "secret", "broken": "["},
                "false_positives": [],
                "security_keywords": "",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid custom pattern 'broken'"):
        analyzer.read_pattern_config(str(pattern_file))


def test_pattern_file_rejects_unsupported_schema(tmp_path):
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text('{"schema_version": 2}', encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported patterns schema_version"):
        analyzer.read_pattern_config(str(pattern_file))


def test_pattern_file_rejects_unknown_fields(tmp_path):
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        '{"schema_version": 1, "pattern": {}}', encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Unknown pattern configuration fields: pattern"):
        analyzer.read_pattern_config(str(pattern_file))


def test_password_line_detected_in_txt_even_if_octet_stream():
    raw = b"# openvpn\nremote 10.0.0.1\npassword = SuperSecret123\n"
    matches = analyzer.check_sensitive_patterns(
        raw, 'application/octet-stream', '10.0.0.1', filename='vpn.txt'
    )
    assert matches, 'expected default regex to match password assignment'
    cats = {m['category'] for m in matches}
    assert 'password_assignment' in cats


def test_pem_block_detected():
    raw = b"-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----\n"
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='key.pem'
    )
    assert any(m['category'] == 'pem_private_block' for m in matches)


def test_cloud_and_token_patterns_have_severity():
    raw = (
        b"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        b"token = ghp_abcdefghijklmnopqrstuvwxyz0123456789AB\n"
        b"db = postgres://user:pass@db.example.local:5432/app\n"
    )
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='secrets.env'
    )
    by_category = {m['category']: m for m in matches}
    assert by_category['aws_secret_access_key']['severity'] == 'Critical'
    assert by_category['github_token']['severity'] == 'Critical'
    assert by_category['database_connection_string']['severity'] == 'Critical'


def test_basic_auth_url_and_jwt_detected():
    jwt = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"
    raw = b"url = https://admin:SuperSecret@example.local/login\njwt = " + jwt + b"\n"
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='notes.txt'
    )
    cats = {m['category'] for m in matches}
    assert 'basic_auth_url' in cats
    assert 'jwt_token' in cats


def test_modern_service_tokens_and_labeled_pii_detected():
    raw = (
        b"stripe=sk_live_1234567890abcdefghijkl\n"
        b"sendgrid=SG.abcdefghijklmnop.QRSTuvwxyz0123456789\n"
        b"sas=https://storage.example/?sv=2023-01-01&sig=abcdefghijklmnopqrstuvwx\n"
        b"card_number: 4111 1111 1111 1111\n"
        b"SSN: 123-45-6789\n"
    )
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='export.txt'
    )
    categories = {item['category'] for item in matches}
    assert {'stripe_secret_key', 'sendgrid_api_key', 'azure_sas_token',
            'credit_card_number', 'us_ssn'} <= categories


def test_financial_identifiers_require_valid_checksums():
    raw = (
        b"card: 4111 1111 1111 1112\n"
        b"invalid_iban = TR330006100519786457841327\n"
        b"valid_iban = TR330006100519786457841326\n"
    )
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='records.txt'
    )

    assert not any(item['category'] == 'credit_card_number' for item in matches)
    ibans = [item['match'] for item in matches if item['category'] == 'iban']
    assert ibans == ['TR330006100519786457841326']


def test_extract_text_uses_filename_for_unknown_mime():
    raw = b"password: x\n"
    text = analyzer._extract_text_for_pattern_scan(
        raw, 'application/octet-stream', 'notes.txt'
    )
    assert text and 'password' in text


def test_minified_js_skips_credential_defaults():
    raw = b'password:!0,image:!0});'
    matches = analyzer.check_sensitive_patterns(
        raw, 'application/javascript', '1.1.1.1', filename='jquery-2.2.3.min.js'
    )
    assert not any(m['category'] in (
        'password_assignment', 'password_spaced_value', 'secret_assignment',
        'api_key_assignment', 'vpn_or_tunnel',
    ) for m in matches)


def test_password_keyword_colon():
    raw = b"password: hidden12\npasswd: abcdefgh\n"
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='notes.txt'
    )
    cats = {m['category'] for m in matches}
    assert 'password_assignment' in cats


def test_utf16_le_content_decodes_and_matches():
    # Windows-style UTF-16 LE without BOM (NUL-heavy buffer triggers utf-16-le path)
    raw = 'password = mypassword\n'.encode('utf-16-le')
    matches = analyzer.check_sensitive_patterns(
        raw, 'application/octet-stream', '10.0.0.1', filename='vpn.txt'
    )
    assert any(m['category'] == 'password_assignment' for m in matches)


def test_decode_utf16_le_bom():
    inner = 'password: test123\n'.encode('utf-16-le')
    raw = b'\xff\xfe' + inner
    text = analyzer._decode_text_bytes(raw)
    assert text and 'password' in text.lower() and 'test123' in text


def test_dic_skips_vpn_psk_noise():
    raw = b'capsicum\nupskilling\n'
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='en_US.dic'
    )
    assert not any(m['category'] == 'vpn_or_tunnel' for m in matches)


def test_password_not_matched_on_minified_boolean():
    raw = b'password:!0,foo:bar'
    matches = analyzer.check_sensitive_patterns(
        raw, 'application/javascript', '10.0.0.1', filename='app.js'
    )
    assert not any(m['category'] == 'password_assignment' for m in matches)


def test_ruby_module_password_not_matched():
    raw = b'Password::TaskConfig.module_refname'
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/x-ruby', '10.0.0.1', filename='tasks.rb'
    )
    assert not any(m['category'] == 'password_assignment' for m in matches)


def test_password_dump_and_device_note_formats():
    raw = (
        b"ExamplePass       (corp.example.com\\jdoe)\n"
        b"root : SuperSecret99\n"
        b"tech-support : AnotherSecret1\n"
        b"password testvalue\n"
        b"parola 1234abcd\n"
    )
    matches = analyzer.check_sensitive_patterns(
        raw, 'text/plain', '10.0.0.1', filename='notes.txt'
    )
    cats = {m['category'] for m in matches}
    assert 'domain_account_password_dump' in cats
    assert 'labeled_account_password' in cats
    assert 'password_labeled_line' in cats


def test_xlsx_extraction_streams_and_closes_workbook(monkeypatch):
    calls = {}

    class Worksheet:
        def iter_rows(self):
            return [[SimpleNamespace(value="password = secret123")]]

    class Workbook:
        sheetnames = ["Sheet1"]

        def __init__(self):
            self.closed = False

        def __getitem__(self, name):
            return Worksheet()

        def close(self):
            self.closed = True

    workbook = Workbook()

    def load_workbook(stream, **kwargs):
        calls.update(kwargs)
        return workbook

    monkeypatch.setitem(
        sys.modules, "openpyxl", SimpleNamespace(load_workbook=load_workbook)
    )

    assert analyzer.extract_xlsx_content(b"xlsx") == "password = secret123"
    assert calls == {"data_only": True, "read_only": True}
    assert workbook.closed is True


def test_bounded_zip_analysis_finds_sensitive_member():
    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("config/secrets.env", "password = archiveSecret123")

    matches = analyzer.check_sensitive_patterns(
        archive_bytes.getvalue(),
        "application/zip",
        "192.0.2.1",
        filename="backup.zip",
        archive_limits={
            "scan_archives": True,
            "archive_max_depth": 1,
            "archive_max_members": 10,
            "archive_max_total_bytes": 1024,
            "archive_max_member_bytes": 1024,
            "archive_max_ratio": 100,
        },
    )

    assert any(
        match["category"] == "password_assignment"
        and match["archive_member"] == "config/secrets.env"
        for match in matches
    )


def test_archive_analysis_skips_unsafe_member_paths():
    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w") as archive:
        archive.writestr("../secrets.env", "password = archiveSecret123")

    matches = analyzer.check_sensitive_patterns(
        archive_bytes.getvalue(),
        "application/zip",
        "192.0.2.1",
        filename="backup.zip",
        archive_limits={
            "scan_archives": True,
            "archive_max_depth": 1,
            "archive_max_members": 10,
            "archive_max_total_bytes": 1024,
            "archive_max_member_bytes": 1024,
            "archive_max_ratio": 100,
        },
    )

    assert not any(match.get("archive_member") for match in matches)
