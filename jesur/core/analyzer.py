import os
import json
import magic
import io
import re
import tarfile
import zipfile
from threading import Lock
from typing import Any, Dict, Optional
from jesur.utils.cache import cache_manager
from jesur.utils.logger import log_error, log_warning

EMPTY_PATTERN_CONFIG: Dict[str, Any] = {
    "schema_version": 1,
    "patterns": {},
    "false_positives": [],
    "security_keywords": "",
}
PATTERNS_FILE = os.path.normpath(
    os.path.join(os.path.dirname(__file__), '..', 'data', 'patterns.json')
)


def _normalize_pattern_config(raw: Any, *, strict: bool = False) -> Dict[str, Any]:
    """Normalize pattern data, optionally rejecting every invalid entry."""
    if not isinstance(raw, dict):
        raise ValueError("patterns.json must contain a JSON object")
    schema_version = raw.get("schema_version", 1)
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError(f"Unsupported patterns schema_version: {schema_version}")

    unknown_fields = sorted(
        set(raw) - {"schema_version", "patterns", "false_positives", "security_keywords"}
    )
    if strict and unknown_fields:
        raise ValueError(f"Unknown pattern configuration fields: {', '.join(unknown_fields)}")

    normalized: Dict[str, Any] = {
        "schema_version": 1,
        "patterns": {},
        "false_positives": [],
        "security_keywords": "",
    }
    validation_errors = []
    custom_patterns = raw.get("patterns", {})
    if not isinstance(custom_patterns, dict):
        raise ValueError("patterns must be a JSON object")
    for category, pattern in custom_patterns.items():
        if not isinstance(category, str) or not isinstance(pattern, str):
            message = "Custom pattern names and expressions must be strings"
            validation_errors.append(message)
            if not strict:
                log_warning(f"Ignoring invalid custom pattern entry: {message}")
            continue
        try:
            re.compile(pattern)
        except re.error as e:
            message = f"Invalid custom pattern {category!r}: {e}"
            validation_errors.append(message)
            if not strict:
                log_warning(f"Ignoring {message.lower()}")
            continue
        normalized["patterns"][category] = pattern

    false_positives = raw.get("false_positives", [])
    if not isinstance(false_positives, list):
        raise ValueError("false_positives must be a JSON array")
    for pattern in false_positives:
        if not isinstance(pattern, str):
            message = "False-positive expressions must be strings"
            validation_errors.append(message)
            if not strict:
                log_warning(f"Ignoring invalid false-positive entry: {message}")
            continue
        try:
            re.compile(pattern)
        except re.error as e:
            message = f"Invalid false-positive pattern: {e}"
            validation_errors.append(message)
            if not strict:
                log_warning(f"Ignoring {message.lower()}")
            continue
        normalized["false_positives"].append(pattern)

    security_keywords = raw.get("security_keywords", "")
    if not isinstance(security_keywords, str):
        raise ValueError("security_keywords must be a string")
    if security_keywords:
        try:
            re.compile(security_keywords)
        except re.error as e:
            message = f"Invalid security_keywords pattern: {e}"
            validation_errors.append(message)
            if not strict:
                log_warning(f"Ignoring {message.lower()}")
        else:
            normalized["security_keywords"] = security_keywords
    if strict and validation_errors:
        raise ValueError("; ".join(validation_errors))
    return normalized


def read_pattern_config(path: str) -> Dict[str, Any]:
    """Read and validate a pattern file, raising a clear error on failure."""
    with open(path, 'r', encoding='utf-8') as pattern_file:
        return _normalize_pattern_config(json.load(pattern_file), strict=True)


def _load_pattern_config(path: str = PATTERNS_FILE) -> Dict[str, Any]:
    try:
        return read_pattern_config(path)
    except FileNotFoundError:
        log_warning(f"Patterns file not found: {path}")
    except (json.JSONDecodeError, UnicodeError, ValueError) as e:
        log_error(f"Invalid patterns file: {e}")
    except OSError as e:
        log_error(f"Could not read patterns.json: {e}")
    return dict(EMPTY_PATTERN_CONFIG)


PATTERNS = _load_pattern_config()


def configure_pattern_file(path: str) -> Dict[str, Any]:
    """Activate a validated custom pattern file for the current process."""
    global PATTERNS
    PATTERNS = read_pattern_config(path)
    cache_manager.clear_cache()
    return PATTERNS

# Extensions: treat as text for decoding when magic returns octet-stream or unknown.
# .txt is always a first-class target (credentials, vpn.txt, notes); keep it in this set.
# .tct included: occasional typo for .txt on SMB shares
TEXT_EXTENSIONS_FOR_CONTENT_SCAN = frozenset({
    '.txt', '.tct',
    '.cfg', '.ini', '.log', '.conf', '.env', '.properties', '.md', '.csv', '.xml',
    '.json', '.yml', '.yaml', '.vpn', '.toml', '.rc', '.sh', '.bat', '.ps1', '.cnf',
    '.config', '.ovpn', '.pem', '.crt', '.csr', '.key', '.cer', '.asc', '.pub',
    '.tf', '.tfvars', '.hcl', '.dockerfile', '.netrc', '.npmrc', '.pypirc', '.reg',
    '.plist', '.service', '.timer', '.sql', '.rdp',
})

# Built-in regex categories (merged with patterns.json; JSON keys override same name)
# Tuned to avoid minified JS (password:!0), Hunspell .dic (substring psk), Ruby Password::
# Separators: = : - – (not only =) for Notepad-style notes.
_PASSWORD_KEYWORDS = r'password|passwd|pwd|parola|sifre|\u015fifre'

DEFAULT_SENSITIVE_PATTERNS = {
    'password_assignment': (
        r'(?i)(?:' + _PASSWORD_KEYWORDS + r')(?!::)\s*[=:;\-–]\s*(?!true\b|false\b|!0\b|!1\b)([^\s;]{2,})'
    ),
    # Tab or multiple spaces between keyword and value (common in .txt / paste dumps)
    'password_spaced_value': (
        r'(?i)(?:' + _PASSWORD_KEYWORDS + r')(?:\t+|[\t ]{2,})(?!true\b|false\b|!0\b|!1\b)(\S{2,})'
    ),
    # Single-space notepad lines: "password test" / "parola 1234"
    'password_labeled_line': (
        r'(?im)^(?:' + _PASSWORD_KEYWORDS + r')\s+(?!true\b|false\b|reset\b|policy\b|strength\b)(\S{3,})'
    ),
    # Dump format: secret then (DOMAIN\account)
    'domain_account_password_dump': (
        r'(?m)^\S{3,64}\s{2,}\([A-Za-z0-9._-]+\\[A-Za-z0-9._-]+\)\s*$'
    ),
    # Device notes: "root : secret" / "tech-support : secret"
    'labeled_account_password': (
        r'(?im)^(?:\d+\s+)?(?:root|admin|administrator|sa|user|username|tech-support|tech)\s*:\s*(?!true\b|false\b)(\S{6,})'
    ),
    'secret_assignment': (
        r'(?i)\bsecret\b\s*[:=]\s*(?!true\b|false\b|!0\b|!1\b)([^\s;]{3,})'
    ),
    'api_key_assignment': (
        r'(?i)(api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*(?!true\b|false\b|!0\b|!1\b)(\S{8,})'
    ),
    'aws_access_key_id': r'\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|ASIA)[A-Z0-9]{16}\b',
    'aws_secret_access_key': (
        r'(?i)\baws[_-]?secret[_-]?access[_-]?key\b\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})'
    ),
    'google_api_key': r'\bAIza[0-9A-Za-z_-]{35}\b',
    'github_token': r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{80,255}\b',
    'gitlab_token': r'\bglpat-[A-Za-z0-9_-]{20,}\b',
    'slack_token': r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b',
    'jwt_token': r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b',
    'basic_auth_url': r'(?i)\b[a-z][a-z0-9+.-]{2,}://[^/\s:@]{2,}:[^@\s/]{2,}@[^\s\'"<>]+',
    'database_connection_string': (
        r'(?i)\b(?:jdbc:(?:mysql|postgresql|sqlserver|oracle)|mongodb(?:\+srv)?://|postgres(?:ql)?://|mysql://|mssql://|redis://)[^\s\'"<>]{8,}'
    ),
    'putty_private_key': r'(?im)^PuTTY-User-Key-File-\d+:',
    'vpn_or_tunnel': (
        r'(?i)(\bpsk\b|pre-shared|shared secret|auth-user-pass|remote\s+[\d.]+|tunnel\s+password)'
    ),
    'pem_private_block': r'-----BEGIN (RSA |OPENSSH |EC |DSA |ED25519 |)?PRIVATE KEY-----',
    # Common third-party service credentials (prefixes are intentionally strict).
    'stripe_secret_key': r'\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b',
    'twilio_api_key': r'\bSK[0-9a-fA-F]{32}\b',
    'sendgrid_api_key': r'\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b',
    'square_access_token': r'\bsq0atp-[A-Za-z0-9_-]{20,}\b',
    'discord_bot_token': r'\b(?:Bot\s+)?[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{20,}\b',
    'telegram_bot_token': r'\b\d{8,10}:[A-Za-z0-9_-]{35}\b',
    'azure_sas_token': r'(?i)\?(?=[^\s#]*\bsig=[^&\s]{20,})(?:[^\s#]+)',
    'npm_token': r'\bnpm_[A-Za-z0-9]{30,}\b',
    # PII/financial records. These are emitted as findings only when a
    # recognizable label is nearby, avoiding bare-number noise in documents.
    'credit_card_number': r'(?i)\b(?:card|cc|credit[ _-]*card|pan)[ _-]*(?:number|no|#)?\s*[:=\-]?\s*((?:\d[ -]?){13,19})\b',
    'us_ssn': r'(?i)\b(?:ssn|social\s*security)\s*(?:number|no|#)?\s*[:=\-]?\s*(\d{3}-\d{2}-\d{4})\b',
    'iban': r'\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b',
    'email_address': r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',
}

CRITICAL_PATTERN_CATEGORIES = frozenset({
    'aws_secret_access_key',
    'github_token',
    'gitlab_token',
    'slack_token',
    'putty_private_key',
    'pem_private_block',
    'database_connection_string',
    'stripe_secret_key',
    'square_access_token',
    'discord_bot_token',
    'telegram_bot_token',
    'npm_token',
})

HIGH_PATTERN_CATEGORIES = frozenset({
    'aws_access_key_id',
    'google_api_key',
    'jwt_token',
    'basic_auth_url',
    'password_assignment',
    'password_spaced_value',
    'password_labeled_line',
    'domain_account_password_dump',
    'labeled_account_password',
    'secret_assignment',
    'api_key_assignment',
    'vpn_or_tunnel',
    'twilio_api_key',
    'sendgrid_api_key',
    'azure_sas_token',
    'credit_card_number',
    'us_ssn',
    'iban',
})


def _severity_for_category(category: str) -> str:
    """Map detection categories to report-friendly severities."""
    if category in CRITICAL_PATTERN_CATEGORIES:
        return 'Critical'
    if category in HIGH_PATTERN_CATEGORIES:
        return 'High'
    return 'Medium'


def _defaults_for_filename(filename: str) -> dict:
    """Drop noisy default categories for minified bundles and spell dictionaries."""
    fn = (filename or '').lower()
    out = dict(DEFAULT_SENSITIVE_PATTERNS)
    if fn.endswith(('.min.js', '.min.css', '.bundle.js')):
        for k in (
            'password_assignment', 'password_spaced_value', 'password_labeled_line',
            'domain_account_password_dump', 'labeled_account_password',
            'secret_assignment', 'api_key_assignment', 'vpn_or_tunnel',
            'jwt_token', 'basic_auth_url',
        ):
            out.pop(k, None)
    elif fn.endswith(('.dic', '.aff')):
        out.pop('vpn_or_tunnel', None)
    return out


def _passes_checksum_validation(category: str, match_text: str) -> bool:
    """Validate structured financial identifiers after their regex matches."""
    if category == 'credit_card_number':
        digits = ''.join(character for character in match_text if character.isdigit())
        if not 13 <= len(digits) <= 19:
            return False
        total = 0
        parity = len(digits) % 2
        for index, character in enumerate(digits):
            value = int(character)
            if index % 2 == parity:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        return total % 10 == 0

    if category == 'iban':
        compact = ''.join(match_text.split()).upper()
        if not 15 <= len(compact) <= 34 or not compact[:2].isalpha():
            return False
        rearranged = compact[4:] + compact[:4]
        remainder = 0
        for character in rearranged:
            encoded = str(ord(character) - 55) if character.isalpha() else character
            for digit in encoded:
                remainder = (remainder * 10 + int(digit)) % 97
        return remainder == 1

    return True


def _looks_like_text_bytes(data: bytes) -> bool:
    """Heuristic: mostly printable ASCII / common whitespace."""
    if not data:
        return False
    sample = data[:8192]
    if len(sample) < 4:
        return all(32 <= b <= 126 or b in (9, 10, 13) for b in sample)
    textish = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return (textish / len(sample)) > 0.88


def _decode_text_bytes(file_content: bytes) -> Optional[str]:
    """
    Decode text files from SMB shares: UTF-8 (with/without BOM), UTF-16 LE/BE (Windows Notepad),
    then Latin-1 fallback.

    UTF-16 LE without BOM must be tried BEFORE utf-8: otherwise Python accepts UTF-16-ASCII bytes
    as valid UTF-8 (NUL U+0000 between each Latin letter), and regex never matches real words.
    """
    if not file_content:
        return None
    # UTF-8 BOM
    if file_content.startswith(b'\xef\xbb\xbf'):
        try:
            return file_content.decode('utf-8-sig')
        except UnicodeDecodeError:
            pass
    # UTF-16 LE / BE with BOM
    if file_content.startswith(b'\xff\xfe'):
        try:
            return file_content.decode('utf-16-le')
        except UnicodeDecodeError:
            try:
                return file_content.decode('utf-16')
            except UnicodeDecodeError:
                pass
    if file_content.startswith(b'\xfe\xff'):
        try:
            return file_content.decode('utf-16-be')
        except UnicodeDecodeError:
            pass
    # UTF-16 without BOM (common on Windows) — MUST run before utf-8 (see docstring)
    if len(file_content) >= 4 and len(file_content) % 2 == 0:
        nul_ratio = file_content.count(0) / len(file_content)
        if nul_ratio > 0.15:
            try:
                return file_content.decode('utf-16-le')
            except UnicodeDecodeError:
                try:
                    return file_content.decode('utf-16-be')
                except UnicodeDecodeError:
                    pass
    try:
        return file_content.decode('utf-8')
    except UnicodeDecodeError:
        pass
    try:
        return file_content.decode('utf-8-sig')
    except UnicodeDecodeError:
        pass
    try:
        return file_content.decode('latin-1')
    except UnicodeDecodeError:
        return None


def _extract_text_for_pattern_scan(
    file_content: bytes, file_type: str, filename: str
) -> Optional[str]:
    """Extract searchable text for pattern matching (MIME + extension fallbacks)."""
    fn = (filename or '').lower()

    if file_type.startswith('application/pdf'):
        return extract_pdf_content(file_content)
    if file_type == 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
        return extract_docx_content(file_content)
    if file_type == 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':
        return extract_xlsx_content(file_content)
    if file_type.startswith('text/'):
        return _decode_text_bytes(file_content)

    _, ext = os.path.splitext(fn)
    if ext in TEXT_EXTENSIONS_FOR_CONTENT_SCAN:
        return _decode_text_bytes(file_content)
    if _looks_like_text_bytes(file_content):
        return _decode_text_bytes(file_content)
    return None


# Global magic instance for better performance
_magic_instance = None
_magic_lock = Lock()

def _get_magic_instance():
    """Get or create global magic instance."""
    global _magic_instance
    with _magic_lock:
        if _magic_instance is None:
            _magic_instance = magic.Magic(mime=True)
        return _magic_instance

def get_file_type(file_content: bytes) -> str:
    """
    Detect file type using magic library.
    
    Args:
        file_content: File content as bytes
        
    Returns:
        MIME type string or "unknown" if detection fails
    """
    try:
        mime = _get_magic_instance()
        with _magic_lock:
            file_type = mime.from_buffer(file_content)
        
        # Excel and Word checks
        if file_type == 'application/vnd.ms-excel' or \
           file_type == 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' or \
           file_type.startswith('application/vnd.ms-excel.') or \
           '.xls' in file_type.lower():
            return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            
        if file_type == 'application/msword' or \
           file_type == 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' or \
           file_type.startswith('application/vnd.ms-word.') or \
           '.doc' in file_type.lower():
            return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
            
        return file_type
    except (IOError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"File type detection IO error: {e}")
        return "unknown"
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"File type detection failed: {e}")
        return "unknown"

def extract_pdf_content(file_content: bytes) -> Optional[str]:
    """
    Extract text content from PDF file.
    
    Args:
        file_content: PDF file content as bytes
        
    Returns:
        Extracted text content or None if extraction fails
    """
    try:
        import pdfplumber
        with io.BytesIO(file_content) as pdf_file, pdfplumber.open(pdf_file) as pdf:
            return "\n".join(page.extract_text() or "" for page in pdf.pages)
    except ImportError:
        from jesur.utils.logger import log_debug
        log_debug("pdfplumber not available, PDF extraction skipped")
        return None
    except (IOError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"PDF extraction IO error: {e}")
        return None
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"PDF extraction failed: {e}")
        return None

def extract_docx_content(file_content: bytes) -> Optional[str]:
    """
    Extract text content from DOCX file.
    
    Args:
        file_content: DOCX file content as bytes
        
    Returns:
        Extracted text content or None if extraction fails
    """
    try:
        import docx

        doc = docx.Document(io.BytesIO(file_content))
        return " ".join(paragraph.text for paragraph in doc.paragraphs)
    except ImportError:
        from jesur.utils.logger import log_debug
        log_debug("python-docx not available, DOCX extraction skipped")
        return None
    except (IOError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"DOCX extraction IO error: {e}")
        return None
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"DOCX extraction failed: {e}")
        return None

def extract_xlsx_content(file_content: bytes) -> Optional[str]:
    """
    Extract text content from XLSX file.
    
    Args:
        file_content: XLSX file content as bytes
        
    Returns:
        Extracted text content or None if extraction fails
    """
    wb = None
    try:
        import openpyxl

        # read_only streams worksheet rows instead of materializing the entire
        # workbook, which matters for compressed XLSX files near the scan limit.
        wb = openpyxl.load_workbook(
            io.BytesIO(file_content), data_only=True, read_only=True
        )
        text: list[str] = []
        for sheet in wb.sheetnames:
            ws = wb[sheet]
            for row in ws.iter_rows():
                text.extend(str(cell.value) for cell in row if cell.value is not None)
        return " ".join(text)
    except ImportError:
        from jesur.utils.logger import log_debug
        log_debug("openpyxl not available, XLSX extraction skipped")
        return None
    except (IOError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"XLSX extraction IO error: {e}")
        return None
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"XLSX extraction failed: {e}")
        return None
    finally:
        if wb is not None:
            wb.close()

def _match_sensitive_text(content: str, filename: str) -> list[dict]:
    results_list: list[dict] = []
    sec_keywords = PATTERNS.get('security_keywords', '')
    if sec_keywords:
        security_pattern = cache_manager.get_compiled_pattern(sec_keywords)
        if security_pattern.search(content):
            results_list.append({
                'category': 'security_keyword',
                'match': 'Contains security-related keywords',
                'severity': 'Medium',
            })

    user_patterns = PATTERNS.get('patterns') or {}
    sensitive_patterns = {**_defaults_for_filename(filename), **user_patterns}
    false_positives = PATTERNS.get('false_positives', [])
    compiled_fps = [cache_manager.get_compiled_pattern(fp) for fp in false_positives]

    from jesur.core.constants import MAX_MATCHES_PER_CATEGORY
    category_counts = {}
    lines = content.split('\n')
    for category, pattern in sensitive_patterns.items():
        compiled_pattern = cache_manager.get_compiled_pattern(pattern)
        category_counts[category] = 0
        for line in lines:
            if category_counts[category] >= MAX_MATCHES_PER_CATEGORY:
                break
            for match in compiled_pattern.finditer(line):
                if category_counts[category] >= MAX_MATCHES_PER_CATEGORY:
                    break
                match_str = match.group(0)
                if (
                    _passes_checksum_validation(category, match_str)
                    and not any(fp.search(match_str) for fp in compiled_fps)
                ):
                    results_list.append({
                        'category': category,
                        'match': match_str,
                        'severity': _severity_for_category(category),
                    })
                    category_counts[category] += 1
    return results_list


def _safe_archive_member_name(name: str) -> bool:
    normalized = name.replace('\\', '/').strip()
    parts = [part for part in normalized.split('/') if part not in ('', '.')]
    return bool(parts) and not normalized.startswith('/') and '..' not in parts and '\x00' not in name


def _scan_archive(
    file_content: bytes,
    filename: str,
    ip: str,
    limits: Dict[str, Any],
    depth: int,
) -> list[dict]:
    """Inspect ZIP/TAR members in memory under strict anti-bomb limits."""
    max_depth = int(limits.get('archive_max_depth', 1))
    if depth >= max_depth:
        return []
    max_members = int(limits.get('archive_max_members', 100))
    max_total = int(limits.get('archive_max_total_bytes', 20 * 1024 * 1024))
    max_member = int(limits.get('archive_max_member_bytes', 2 * 1024 * 1024))
    max_ratio = float(limits.get('archive_max_ratio', 100.0))
    total_read = 0
    findings: list[dict] = []
    lower_name = filename.lower()

    def analyze_member(member_name: str, data: bytes) -> None:
        member_type = get_file_type(data)
        nested = check_sensitive_patterns(
            data,
            member_type,
            ip,
            filename=member_name,
            archive_limits=limits,
            _archive_depth=depth + 1,
        )
        for finding in nested:
            inner = finding.get('archive_member')
            finding['archive_member'] = (
                f"{member_name}!{inner}" if inner else member_name
            )
            findings.append(finding)

    try:
        if lower_name.endswith('.zip') or zipfile.is_zipfile(io.BytesIO(file_content)):
            with zipfile.ZipFile(io.BytesIO(file_content)) as zip_archive:
                for index, zip_member in enumerate(zip_archive.infolist()):
                    if index >= max_members or total_read >= max_total:
                        break
                    if zip_member.is_dir() or zip_member.flag_bits & 0x1:
                        continue
                    if not _safe_archive_member_name(zip_member.filename):
                        continue
                    if zip_member.file_size > max_member or zip_member.file_size > max_total - total_read:
                        continue
                    if zip_member.file_size / max(1, zip_member.compress_size) > max_ratio:
                        continue
                    with zip_archive.open(zip_member, 'r') as zip_source:
                        data = zip_source.read(zip_member.file_size + 1)
                    if len(data) != zip_member.file_size:
                        continue
                    total_read += len(data)
                    analyze_member(zip_member.filename, data)
        elif lower_name.endswith(('.tar', '.tar.gz', '.tgz')):
            with tarfile.open(fileobj=io.BytesIO(file_content), mode='r:*') as tar_archive:
                for index, tar_member in enumerate(tar_archive):
                    if index >= max_members or total_read >= max_total:
                        break
                    if not tar_member.isfile() or not _safe_archive_member_name(tar_member.name):
                        continue
                    if tar_member.size > max_member or tar_member.size > max_total - total_read:
                        # Advancing past an oversized compressed TAR member can
                        # itself require expanding the entire payload.
                        break
                    tar_source = tar_archive.extractfile(tar_member)
                    if tar_source is None:
                        continue
                    with tar_source:
                        data = tar_source.read(tar_member.size + 1)
                    if len(data) != tar_member.size:
                        continue
                    total_read += len(data)
                    analyze_member(tar_member.name, data)
    except (OSError, tarfile.TarError, zipfile.BadZipFile, RuntimeError, ValueError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Archive analysis skipped for {filename}: {e}")
    return findings


def check_sensitive_patterns(
    file_content: bytes,
    file_type: str,
    ip: str,
    filename: str = '',
    *,
    archive_limits: Optional[Dict[str, Any]] = None,
    _archive_depth: int = 0,
) -> list:
    """
    Check file content for sensitive patterns (defaults + patterns.json).

    JSON overrides categories with the same key name. When patterns.json was
    empty, no content matches were found; defaults fix common cases (password=,
    VPN secrets, PEM blocks) and text extraction for .txt even if magic says
    application/octet-stream.
    """
    results_list: list[dict] = []
    content = _extract_text_for_pattern_scan(file_content, file_type, filename)
    if content:
        results_list.extend(_match_sensitive_text(content, filename))
    if archive_limits and archive_limits.get('scan_archives'):
        results_list.extend(
            _scan_archive(file_content, filename, ip, archive_limits, _archive_depth)
        )
    return results_list
