import os
import tempfile
import re
import hashlib
import secrets
import threading
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import time
from io import BytesIO
from queue import Queue
from typing import Optional, Dict, List, Any, Set, Tuple, Callable

from smb.smb_structs import ProtocolError

from jesur.core import context
from jesur.core.context import scan_status, shutdown_flag, worker_should_stop, update_partial_snapshot
from jesur.core.connection import connection_pool, retry_on_failure, check_port
from jesur.core.analyzer import (
    get_file_type,
    check_sensitive_patterns,
    TEXT_EXTENSIONS_FOR_CONTENT_SCAN,
)
from jesur.utils.common import Colors, print_section, print_finding, normalize_smb_path, verbose_print, quiet_print
from jesur.utils.errors import compact_exception_message

# Import constants
from jesur.core.constants import (
    TIMEOUT_PORT_SCAN, TIMEOUT_CONNECTION, TIMEOUT_SHARE_LIST,
    TIMEOUT_FILE_READ, TIMEOUT_FILE_WRITE, TIMEOUT_DIR_LIST,
    TIMEOUT_AUTH, TIMEOUT_OPERATION, TIMEOUT_FILE_MINIMUM,
    TIMEOUT_LARGE_FILE, TIMEOUT_CHUNK_MAX,
    MAX_FILE_SIZE_DEFAULT, MAX_READ_BYTES_DEFAULT,
    CHUNK_SIZE_DEFAULT,
    LARGE_FILE_THRESHOLD, MAX_DIRECTORY_DEPTH
)

# Timeout configuration constants (for backward compatibility)
TIMEOUT_SETTINGS = {
    'port_scan': TIMEOUT_PORT_SCAN,
    'connection': TIMEOUT_CONNECTION,
    'share_list': TIMEOUT_SHARE_LIST,
    'file_read': TIMEOUT_FILE_READ,
    'file_write': TIMEOUT_FILE_WRITE,
    'dir_list': TIMEOUT_DIR_LIST,
    'auth': TIMEOUT_AUTH,
    'operation': TIMEOUT_OPERATION
}

# File size constants (for backward compatibility)
DEFAULT_MAX_FILE_SIZE = MAX_FILE_SIZE_DEFAULT
DEFAULT_MAX_READ_BYTES = MAX_READ_BYTES_DEFAULT
DEFAULT_CHUNK_SIZE = CHUNK_SIZE_DEFAULT
MIN_FILE_TIMEOUT = TIMEOUT_FILE_MINIMUM

# Sensitive file extensions (Hardcoded as they are structural logic, not just regex content)
SENSITIVE_EXTENSIONS = {
    # Password Managers
    '.kdbx': 'KeePass Password Database',
    '.kdb': 'KeePass Password Database (Legacy)',
    '.key': 'KeePass Key File',
    '.1pif': '1Password Import File',
    '.opvault': '1Password Vault',
    '.rtsz': 'RoyalTS Connection Package',
    '.rtsx': 'RoyalTS Connection File',
    
    # Remote Connection Tools
    '.ppk': 'PuTTY Private Key File',
    '.rdp': 'Remote Desktop Connection Settings',
    '.remmina': 'Remmina Remote Connection File',
    '.rdg': 'Remote Desktop Gateway Settings',
    '.rdm': 'Remote Desktop Manager Settings',
    
    # Certificates and Keys
    '.crt': 'SSL/TLS Certificate',
    '.pem': 'Privacy Enhanced Mail Certificate',
    '.cer': 'Security Certificate',
    '.pfx': 'PKCS#12 Certificate',
    '.p12': 'PKCS#12 Certificate Bundle',
    '.jks': 'Java KeyStore',
    '.keystore': 'Java KeyStore File',
    
    # VPN and Remote Access
    '.ovpn': 'OpenVPN Configuration File',
    '.vnc': 'VNC Configuration File',
    
    # Cloud Credentials
    '.tfstate': 'Terraform State File',
    '.tfvars': 'Terraform Variables File',
    
    # Database Files
    '.sql': 'SQL Database Dump',
    '.dump': 'Database Dump File',
    '.db': 'Database File',
    '.sqlite': 'SQLite Database',
    '.sqlite3': 'SQLite3 Database',
    '.mdb': 'Microsoft Access Database',
    
    # Backup Files
    '.bak': 'Backup File',
    '.backup': 'Backup File',
    '.old': 'Old/Backup File',
    '.orig': 'Original/Backup File',
    
    # Configuration Files with Credentials
    '.env': 'Environment Variables File',
    '.htpasswd': 'Apache Password File',
    
    # Session and Token Files
    '.session': 'Session File',
    '.token': 'Token File',
    '.api_key': 'API Key File',

    # Pentest Evidence and Reconnaissance
    '.dmp': 'Memory Dump File',
    '.dit': 'Active Directory Database File',
    '.pcap': 'Packet Capture File',
    '.pcapng': 'Packet Capture File',
    '.har': 'HTTP Archive File',
    '.nessus': 'Nessus Scan Export',
    '.nmap': 'Nmap Scan Output',
    '.gnmap': 'Nmap Grepable Output',
    '.pwdump': 'Password Hash Dump',
    '.hccapx': 'Wireless Hash Capture',
    '.kirbi': 'Kerberos Ticket File',
    '.ccache': 'Kerberos Credential Cache',
    '.psafe3': 'Password Safe Database',
    '.agilekeychain': '1Password Keychain',
}

SENSITIVE_FILENAMES = {
    # SSH Keys and Configuration
    'id_rsa': 'SSH RSA Private Key',
    'id_dsa': 'SSH DSA Private Key',
    'id_ecdsa': 'SSH ECDSA Private Key',
    'id_ed25519': 'SSH ED25519 Private Key',
    'known_hosts': 'SSH Known Hosts File',
    'authorized_keys': 'SSH Authorized Keys File',
    
    # Remote Connection Managers
    'confCons.xml': 'mRemoteNG Connection Configuration',
    'WinSCP.ini': 'WinSCP Configuration File',
    'FileZilla.xml': 'FileZilla Connection Settings',
    'filezilla.xml': 'FileZilla Connection Settings',
    'MobaXterm.ini': 'MobaXterm Configuration File',
    'remmina.pref': 'Remmina Preferences File',
    'SecureCRT.ini': 'SecureCRT Configuration File',
    'Global.ini': 'SecureCRT Global Settings',
    'SuperPuTTY.xml': 'SuperPuTTY Sessions',
    'sessions.xml': 'Terminal Sessions Configuration',
    'terminals.config': 'Terminals Configuration',
    'terminals.xml': 'Terminals XML Configuration',
    'RemoteDesktopManager.xml': 'Remote Desktop Manager Configuration',
    
    # Password Manager Files
    'lastpass.csv': 'LastPass Export File',
    'lastpass_export.csv': 'LastPass Export File',
    'data.json': 'Bitwarden Data File',
    'bitwarden.json': 'Bitwarden Configuration',
    'dashlane.db': 'Dashlane Database',
    'RoboForm.dat': 'RoboForm Data File',
    '1Password.opvault': '1Password Vault Directory',
    
    # Browser Credentials
    'Login Data': 'Chrome/Edge Saved Passwords',
    'Web Data': 'Chrome/Edge Web Data',
    'key4.db': 'Firefox Password Database',
    'logins.json': 'Firefox Saved Logins',
    'key3.db': 'Firefox Legacy Password Database',
    
    # Cloud Credentials
    'credentials': 'AWS Credentials File',
    'azureProfile.json': 'Azure Profile',
    'azureCredentials.json': 'Azure Credentials',
    'service-account.json': 'GCP Service Account',
    'gcloud': 'GCP Configuration Directory',
    'terraform.tfstate': 'Terraform State File',
    'terraform.tfvars': 'Terraform Variables',
    'vault.hcl': 'HashiCorp Vault Configuration',
    '.vault-token': 'HashiCorp Vault Token',
    
    # CI/CD Credentials
    'credentials.xml': 'Jenkins Credentials',
    'config.xml': 'Jenkins Configuration',
    'gitlab-secrets.json': 'GitLab Secrets',
    '.gitlab-ci.yml': 'GitLab CI Configuration',
    'GITHUB_TOKEN': 'GitHub Token File',
    
    # Docker and Container Configs
    'docker-compose.yml': 'Docker Compose Configuration',
    'kubeconfig': 'Kubernetes Configuration',
    
    # Development Credentials
    '.env': 'Environment Variables',
    '.env.local': 'Local Environment Variables',
    '.env.production': 'Production Environment Variables',
    '.env.development': 'Development Environment Variables',
    '.npmrc': 'NPM Configuration',
    'pip.conf': 'PIP Configuration',
    '.pypirc': 'Python Package Index Config',
    'secrets.yml': 'Ansible Vault Secrets',
    'secrets.yaml': 'Ansible Vault Secrets',
    'vault_pass': 'Ansible Vault Password',
    'application.properties': 'Java Application Properties',
    'application.yml': 'Java Application YAML',
    'settings.json': 'Application Settings',
    'config.ini': 'Configuration File',
    'config.json': 'Configuration JSON',
    
    # Git Credentials
    '.git-credentials': 'Git Credentials',
    '.gitconfig': 'Git Configuration',
    
    # Windows Credentials
    'Credentials.xml': 'Windows Credential Manager',
    'NTUSER.DAT': 'Windows Registry Hive',
    
    # System Files
    'passwd': 'Password File',
    'shadow': 'Shadow Password File',
    '.htpasswd': 'Apache Password File',
    '.htaccess': 'Apache Configuration',
    
    # API Keys and Tokens
    'api_keys.txt': 'API Keys File',
    '.api_key': 'API Key File',
    'api_key': 'API Key File',
    'token': 'Token File',
    '.token': 'Token File',
    
    # Session Files
    'session.dat': 'Session Data',
    '.session': 'Session File',
    
    # CyberArk
    'vault.ini': 'CyberArk Vault Configuration',
    'cyberark.config': 'CyberArk Configuration',

    # Web and Application Configuration
    'web.config': 'ASP.NET Web Configuration',
    'app.config': 'Application Configuration',
    'appsettings.json': 'ASP.NET Application Settings',
    'appsettings.production.json': 'Production Application Settings',
    'appsettings.development.json': 'Development Application Settings',
    'connectionstrings.config': 'Connection Strings Configuration',
    'wp-config.php': 'WordPress Configuration',
    'LocalSettings.php': 'MediaWiki Configuration',
    'database.yml': 'Rails Database Configuration',
    'secrets.json': 'Application Secrets File',
    'settings.py': 'Python Application Settings',
    'local_settings.py': 'Python Local Settings',

    # Cloud, DevOps, and Package Manager Credentials
    '.netrc': 'Netrc Credentials File',
    'netrc': 'Netrc Credentials File',
    '.dockerconfigjson': 'Docker Registry Credentials',
    'nuget.config': 'NuGet Configuration',
    'maven-settings.xml': 'Maven Settings',
    'settings.xml': 'Maven Settings',
    'ansible.cfg': 'Ansible Configuration',
    'inventory.ini': 'Ansible Inventory',
    'hosts.ini': 'Ansible Inventory',

    # Windows and Active Directory Artifacts
    'ntds.dit': 'Active Directory Database',
    'lsass.dmp': 'LSASS Memory Dump',
    'sam.save': 'Windows SAM Backup',
    'system.save': 'Windows SYSTEM Backup',
    'security.save': 'Windows SECURITY Backup',
    'unattend.xml': 'Windows Unattended Install File',
    'autounattend.xml': 'Windows Unattended Install File',
    'sysprep.inf': 'Windows Sysprep Configuration',
    'sysprep.xml': 'Windows Sysprep Configuration',

    # Offensive Tool and Recon Output
    'mimikatz.log': 'Credential Dumping Tool Output',
    'hashdump.txt': 'Password Hash Dump',
    'secretsdump.txt': 'Secrets Dump Output',
    'sharphound.zip': 'SharpHound Collection Archive',
    'bloodhound.zip': 'BloodHound Collection Archive',
    'loot.zip': 'Collected Assessment Evidence',
}

SENSITIVE_PATH_PATTERNS = (
    (re.compile(r'(?i)(^|\\)\.aws\\(credentials|config)$'), 'AWS CLI Credentials'),
    (re.compile(r'(?i)(^|\\)\.azure\\(azureProfile\.json|azureCredentials\.json|accessTokens\.json)$'), 'Azure CLI Credentials'),
    (re.compile(r'(?i)(^|\\)\.kube\\config$'), 'Kubernetes Configuration'),
    (re.compile(r'(?i)(^|\\)\.docker\\config\.json$'), 'Docker Registry Credentials'),
    (re.compile(r'(?i)(^|\\)\.m2\\settings\.xml$'), 'Maven Settings'),
    (re.compile(r'(?i)(^|\\)\.gradle\\gradle\.properties$'), 'Gradle Properties'),
    (re.compile(r'(?i)(^|\\)\.ssh\\(config|known_hosts|authorized_keys|id_rsa|id_dsa|id_ecdsa|id_ed25519)(\..*)?$'), 'SSH Credential Artifact'),
    (re.compile(r'(?i)(^|\\)(web|app|application)\.config$'), 'Application Configuration'),
    (re.compile(r'(?i)(^|\\)appsettings(\.[^\\]+)?\.json$'), 'ASP.NET Application Settings'),
    (re.compile(r'(?i)(^|\\)(prod|production|stage|staging|dev|development|test)\.env$'), 'Environment Secrets File'),
    (re.compile(r'(?i)(^|\\)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\..*)?$'), 'SSH Private Key'),
    (re.compile(r'(?i)(^|\\)windows\\system32\\config\\(sam|system|security)$'), 'Windows Registry Hive'),
    (re.compile(r'(?i)(^|\\)ntuser\.dat$'), 'Windows Registry Hive'),
    (re.compile(r'(?i)(^|\\)(lsass|memory|process)\.dmp$'), 'Memory Dump File'),
    (re.compile(r'(?i)(^|\\)(ntds\.dit|ntds\.dit\.bak)$'), 'Active Directory Database'),
    (re.compile(r'(?i)(^|\\)(unattend|autounattend|sysprep)\.(xml|inf)$'), 'Windows Deployment Secrets'),
    (re.compile(r'(?i)(^|\\)(sharphound|bloodhound|powerview|mimikatz|secretsdump|hashdump)[^\\]*$'), 'Assessment Tool Output'),
)

BINARY_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.bin', '.dat', '.db', '.msi', '.com', '.ocx', '.drv', 
    '.efi', '.rom', '.so', '.dylib', '.o', '.obj', '.lib', '.a', '.pyc', '.pyo', 
    '.pyd', '.ko', '.class', '.jar', '.war', '.ear', '.iso', '.img', '.vhd', '.vmdk', 
    '.qcow2', '.vdi', '.mui'
}

# Compiler/SDK sources collide with credential tokens (credentialprovider.h).
SOURCE_AND_SDK_EXTENSIONS = {
    '.h', '.hpp', '.hh', '.c', '.cc', '.cpp', '.cxx', '.cs', '.def', '.s', '.asm',
    '.java', '.go', '.rs', '.m', '.mm',
}

_ACCESS_ERROR_TYPES = {
    'OperationFailure', 'NotReadyError', 'SMBTimeout', 'NotConnectedError',
}

# Shares that must never be scanned regardless of CLI/config.
ALWAYS_EXCLUDED_SHARES = {"IPC$", "PRINT$"}

# Common system/cache files that should not be treated as sensitive
# solely because of generic extensions such as ".db".
KNOWN_BENIGN_FILENAMES = {"thumbs.db"}
SENSITIVE_FILENAMES_LOWER = {
    filename.lower(): description
    for filename, description in SENSITIVE_FILENAMES.items()
}

CRITICAL_FILE_KEYWORDS = (
    'Private Key',
    'Password Database',
    'Saved Passwords',
    'Active Directory Database',
    'LSASS',
    'Memory Dump',
    'Windows Registry Hive',
    'Kerberos',
    'Hash Dump',
    'Secrets Dump',
    'Credential Extraction',
)

# Second token after "password-" / "passwd-" in stems like password-reset.js (UI code, not secrets)
_PASSWORD_FILENAME_UI_SUFFIXES = frozenset({
    'reset', 'policy', 'strength', 'recovery', 'hint', 'rules', 'generator', 'meter',
    'field', 'validation', 'toggle', 'show', 'hide', 'form', 'requirements', 'forgot',
    'confirm', 'create', 'update', 'verify', 'check', 'test', 'input', 'label', 'wrapper',
    'component', 'module', 'page', 'router', 'auth', 'oauth', 'bar', 'box', 'container',
    'flow', 'wizard', 'modal', 'dialog', 'validator', 'criteria', 'score', 'complexity',
    'expiry', 'history', 'expired', 'lock', 'unlock', 'change',
})
_PASSWORD_FILENAME_PREFIXES = ('password', 'passwd', 'parola', 'sifre')
_PASSWORD_FILENAME_TOKENS = frozenset({
    'password', 'passwords', 'passwd', 'pwd', 'parola', 'parolalar', 'sifre', 'sifreler',
})

_ARCHIVE_EXTENSIONS = frozenset({
    '.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz',
})

_BACKUP_EXTENSIONS = _ARCHIVE_EXTENSIONS | frozenset({
    '.bak', '.backup', '.old', '.orig', '.sql', '.dump', '.db', '.sqlite',
    '.sqlite3', '.config', '.conf', '.ini', '.json', '.xml', '.yml', '.yaml',
})


def _filename_stem_tokens(filename_lower: str) -> List[str]:
    """Split filename stem into segments (underscores, dots, hyphens, slashes)."""
    stem, _ = os.path.splitext(filename_lower)
    return [p for p in re.split(r'[-_.\s/\\]+', stem) if p]


def _fold_filename_token(token: str) -> str:
    """Fold marks so password-file stems still match after Latin extras."""
    folded = ''.join(
        character
        for character in unicodedata.normalize('NFKD', token)
        if not unicodedata.combining(character)
    )
    return folded.replace('\u0131', 'i').replace('\u0130', 'i').lower()


def _is_access_or_transport_error(exc: BaseException) -> bool:
    """True for permission denials and expected SMB transport failures."""
    if isinstance(exc, (ConnectionError, TimeoutError, OSError, PermissionError)):
        return True
    return type(exc).__name__ in _ACCESS_ERROR_TYPES


def _sensitive_type_for_file(filename: str, display_path: str, file_extension: str) -> Optional[str]:
    """Classify a remote file using path, exact name, extension, then keywords."""
    filename_lower = filename.lower()
    sensitive_type = _match_sensitive_path(display_path or '') or _lookup_sensitive_filename(filename)
    if sensitive_type:
        return sensitive_type
    if file_extension in SENSITIVE_EXTENSIONS and not _is_known_benign_filename(filename_lower):
        return SENSITIVE_EXTENSIONS[file_extension]
    if file_extension in BINARY_EXTENSIONS or file_extension in SOURCE_AND_SDK_EXTENSIONS:
        return None
    return _match_sensitive_keyword_filename(filename_lower)


def _is_known_benign_filename(filename_lower: str) -> bool:
    """Return True for known non-sensitive system/cache filenames."""
    return filename_lower in KNOWN_BENIGN_FILENAMES


def _lookup_sensitive_filename(filename: str) -> Optional[str]:
    """Return the sensitive-file description using case-insensitive SMB semantics."""
    return SENSITIVE_FILENAMES.get(filename) or SENSITIVE_FILENAMES_LOWER.get(filename.lower())


def _match_sensitive_path(path: str) -> Optional[str]:
    """Return a sensitive-file description using path-aware rules."""
    normalized = normalize_smb_path(path or '') or ''
    for pattern, description in SENSITIVE_PATH_PATTERNS:
        if pattern.search(normalized):
            return description
    return None


def _severity_for_sensitive_file(description: Optional[str]) -> str:
    """Map sensitive file descriptions to report-friendly severities."""
    if not description:
        return 'High'
    if any(keyword in description for keyword in CRITICAL_FILE_KEYWORDS):
        return 'Critical'
    return 'High'


def _match_sensitive_keyword_filename(filename_lower: str) -> Optional[str]:
    """
    Match sensitive filename keywords as distinct tokens or delimited phrases,
    not as substrings inside unrelated words (e.g. FXSAPI.DLL must not match 'api').
    """
    tokens = [_fold_filename_token(token) for token in _filename_stem_tokens(filename_lower)]
    if not tokens:
        return None
    _, ext = os.path.splitext(filename_lower)

    # password-reset.js / passwd-policy.css — web UI assets, not credential files
    if len(tokens) >= 2 and tokens[0] in ('password', 'passwd'):
        if tokens[1] in _PASSWORD_FILENAME_UI_SUFFIXES:
            return None

    for t in tokens:
        if t in _PASSWORD_FILENAME_TOKENS or t.startswith(_PASSWORD_FILENAME_PREFIXES):
            return 'Password File'

    for t in tokens:
        if t in ('secret', 'secrets'):
            return 'Secret File'
        if t.startswith('secret_') or t.endswith('_secret') or t.endswith('_secrets') or t.startswith('secrets_'):
            return 'Secret File'

    for t in tokens:
        if t in ('cred', 'credential', 'credentials'):
            return 'Credential File'
        if t.startswith('cred_') or t.endswith('_cred'):
            return 'Credential File'
        if t.endswith('credential') or t.endswith('credentials'):
            return 'Credential File'

    for t in tokens:
        if t in ('hash', 'hashes'):
            return 'Hash File'
        if t.startswith('hash_') or t.endswith('_hash') or t.endswith('_hashes'):
            return 'Hash File'

    # API before generic "key" token (e.g. my_api_key.txt is API, not Key)
    if re.search(r'(?i)(^|[-_.])(api[_-]?key|apikey|apikeys)([-_.]|$)', filename_lower):
        return 'API File'
    for t in tokens:
        if t in ('api', 'apikey', 'apikeys'):
            return 'API File'
        if t.startswith('api_') or t.endswith('_api'):
            return 'API File'
        if t.startswith('api-') or t.endswith('-api'):
            return 'API File'

    for t in tokens:
        if t in ('key', 'keys'):
            return 'Key File'
        if t.startswith('key_') or t.endswith('_key') or t.endswith('_keys'):
            return 'Key File'
    if re.search(r'(?i)(^|[-_.])(id_rsa|privatekey|sshkey|authorized_keys)([-_.]|$)', filename_lower):
        return 'Key File'

    for t in tokens:
        if t in ('token', 'tokens'):
            return 'Token File'
        if t.startswith('token_') or t.endswith('_token'):
            return 'Token File'

    for t in tokens:
        if t.startswith('nessus'):
            return 'Nessus Scan File'
        if t in ('sharphound', 'bloodhound', 'powerview', 'mimikatz', 'secretsdump', 'hashdump'):
            return 'Assessment Tool Output'
        if t in ('ntds', 'lsass'):
            return 'Credential Extraction Artifact'
        if t in ('unattend', 'autounattend', 'sysprep'):
            return 'Windows Deployment Secrets'
        if t in ('backup', 'backups', 'dump', 'dumps', 'export', 'exports', 'loot') and ext in _BACKUP_EXTENSIONS:
            return 'Backup or Export File'

    return None


def check_share_permissions(
    conn: Any,
    share_name: str,
    local_stats: Dict[str, int],
    timeout: int = TIMEOUT_SETTINGS['operation']
) -> Dict[str, bool]:
    """
    Check read and write permissions for a share.
    
    Args:
        conn: SMB connection object
        share_name: Name of the share to check
        local_stats: Thread-local statistics dictionary to update
        timeout: Operation timeout in seconds
        
    Returns:
        Dictionary with 'read' and 'write' boolean permissions
    """
    permissions = {'read': False, 'write': False}
    test_file_path = None
    try:
        # Check read permission
        try:
            verbose_print(f"\t\t[*] Checking read permission for {share_name}...")
            conn.listPath(share_name, '/', timeout=timeout)
            permissions['read'] = True
            verbose_print(f"\t\t[+] Read permission granted for {share_name}")
            local_stats['readable_shares'] += 1
        except ProtocolError:
            raise
        except Exception as e:
            if _is_access_or_transport_error(e):
                verbose_print(f"\t\t[-] No read permission for {share_name}: {type(e).__name__}")
            else:
                verbose_print(f"\t\t[-] Error checking read permission for {share_name}: {type(e).__name__}")
            
        # Check write permission
        if permissions['read']:
            try:
                verbose_print(f"\t\t[*] Checking write permission for {share_name}...")
                # A fixed filename could overwrite and then delete a legitimate
                # remote file. Use an unpredictable, per-check name instead.
                test_filename = f'__jesur_write_test_{secrets.token_hex(12)}.tmp'
                test_data = b'test'
                with tempfile.NamedTemporaryFile() as temp_file:
                    temp_file.write(test_data)
                    temp_file.seek(0)
                    try:
                        test_file_path = f'/{test_filename}'
                        conn.storeFile(share_name, test_file_path, temp_file, timeout=TIMEOUT_SETTINGS['file_write'])
                        permissions['write'] = True
                        conn.deleteFiles(share_name, test_file_path, timeout=timeout)
                        verbose_print(f"\t\t[+] Write permission granted for {share_name}")
                        local_stats['writable_shares'] += 1
                    except Exception as e:
                        if _is_access_or_transport_error(e):
                            verbose_print(f"\t\t[-] No write permission for {share_name}: {type(e).__name__}")
                        else:
                            verbose_print(f"\t\t[-] Error checking write permission for {share_name}: {type(e).__name__}")
            except Exception as e:
                if _is_access_or_transport_error(e):
                    verbose_print(f"\t\t[-] No write permission for {share_name}: {type(e).__name__}")
                else:
                    verbose_print(f"\t\t[-] Error checking write permission for {share_name}: {type(e).__name__}")
    except ProtocolError:
        raise
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Unexpected error in permission check for {share_name}: {e}")
    finally:
        # Cleanup test file if it exists
        if test_file_path:
            try:
                conn.deleteFiles(share_name, test_file_path, timeout=timeout)
            except (ConnectionError, TimeoutError, OSError):
                # Expected - file may not exist or connection closed
                pass
            except Exception as e:
                from jesur.utils.logger import log_debug
                log_debug(f"Error cleaning up test file: {e}")
    return permissions

def read_file_content(
    conn: Any,
    share: str,
    file_path: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    timeout: int = TIMEOUT_SETTINGS['file_read'],
    file_size: Optional[int] = None,
) -> Optional[bytes]:
    """
    Read file content from SMB share with chunking and improved timeout management.
    
    Args:
        conn: SMB connection object
        share: Share name
        file_path: Path to file on share
        chunk_size: Size of each chunk to read in bytes
        timeout: Timeout per operation in seconds
        file_size: Optional metadata size used to detect premature EOF
        
    Returns:
        File content as bytes, or None if read failed
    """
    if shutdown_flag.is_set():
        return None
    
    from jesur.core import context
    filters = getattr(context, 'scan_filters', {})
    max_read_bytes = filters.get('max_read_bytes', DEFAULT_MAX_READ_BYTES)
    target_bytes = max_read_bytes
    if file_size is not None and file_size >= 0:
        target_bytes = min(max_read_bytes, file_size)
    per_file_timeout = max(timeout, MIN_FILE_TIMEOUT)
    
    normalized_path = file_path.replace('\\', '/')
    if normalized_path.startswith('/'):
        normalized_path = normalized_path.lstrip('/')
    
    buf = BytesIO()
    offset = 0
    start_time = time.monotonic()
    
    try:
        from jesur.core.constants import RETRY_BASE_DELAY, RETRY_MAX_ATTEMPTS

        while offset < target_bytes:
            if shutdown_flag.is_set():
                return None
            
            # Check overall timeout
            elapsed = time.monotonic() - start_time
            if elapsed > per_file_timeout:
                verbose_print(f"[*] File read timeout after {elapsed:.1f}s: {file_path}")
                return None
            
            # Check per-chunk timeout (prevent hanging on slow reads)
            chunk_timeout = min(timeout, TIMEOUT_CHUNK_MAX)
            
            remaining = target_bytes - offset
            read_len = min(chunk_size, remaining)
            budget = getattr(context, 'scan_budget', None)
            reserved_read = read_len
            if budget is not None:
                reserved_read = budget.reserve_up_to('bytes_read', read_len)
                if reserved_read <= 0:
                    verbose_print("[*] Global read budget exhausted")
                    break
                read_len = reserved_read
            
            chunk = None
            last_error: Optional[BaseException] = None
            for attempt in range(RETRY_MAX_ATTEMPTS):
                if shutdown_flag.is_set():
                    if budget is not None:
                        budget.release('bytes_read', reserved_read)
                    return None
                if time.monotonic() - start_time > per_file_timeout:
                    break
                try:
                    # A fresh buffer prevents bytes written by a failed attempt
                    # from being confused with a successful retry.
                    temp_chunk = BytesIO()
                    conn.retrieveFileFromOffset(
                        share,
                        normalized_path,
                        temp_chunk,
                        offset,
                        read_len,
                        timeout=chunk_timeout,
                    )
                    chunk = temp_chunk.getvalue()
                    last_error = None
                    break
                except Exception as exc:
                    last_error = exc
                    if not _is_access_or_transport_error(exc):
                        break
                    if attempt < RETRY_MAX_ATTEMPTS - 1:
                        delay = RETRY_BASE_DELAY * (2 ** attempt)
                        remaining_timeout = per_file_timeout - (
                            time.monotonic() - start_time
                        )
                        if remaining_timeout <= 0:
                            break
                        time.sleep(min(delay, remaining_timeout))

            if chunk is None:
                if budget is not None:
                    budget.release('bytes_read', reserved_read)
                from jesur.utils.logger import log_debug
                detail = compact_exception_message(last_error) if last_error else "timeout"
                log_debug(
                    f"Incomplete content read discarded at offset {offset} "
                    f"for {file_path}: {detail}"
                )
                return None

            if budget is not None and len(chunk) < reserved_read:
                budget.release('bytes_read', reserved_read - len(chunk))

            if not chunk:
                # Without metadata, a zero-byte response is the only available
                # EOF signal. With metadata, it is an incomplete read.
                if file_size is None:
                    break
                from jesur.utils.logger import log_debug
                log_debug(
                    f"Premature EOF discarded at offset {offset} for {file_path} "
                    f"(expected {target_bytes} bytes)"
                )
                return None

            buf.write(chunk)
            offset += len(chunk)
            # A short read is a valid EOF only when size metadata is absent.
            # When size is known, continue exactly from the returned offset.
            if len(chunk) < read_len and file_size is None:
                break
        
        if file_size is not None and offset < target_bytes:
            return None
        return buf.getvalue()
    except (ConnectionError, TimeoutError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Network error reading file {file_path}: {e}")
        return None
    except Exception as e:
        from jesur.utils.logger import log_error
        log_error(f"Unexpected error reading file {file_path}: {e}", exc_info=True)
        return None


def _format_smb_timestamp(value: Any) -> str:
    """Format SMB timestamps without failing the scan on malformed metadata."""
    try:
        if value is None:
            return ""
        return datetime.fromtimestamp(value).strftime('%Y-%m-%d %H:%M:%S')
    except (OSError, OverflowError, TypeError, ValueError):
        return ""


def _sanitize_path(file_path: Optional[str]) -> Optional[str]:
    """
    Sanitize and normalize file path, prevent path traversal attacks.
    
    Args:
        file_path: Raw file path from SMB share
        
    Returns:
        Sanitized path or None if path is invalid/dangerous
    """
    if not file_path or not isinstance(file_path, str):
        return None
    
    from urllib.parse import unquote

    if '\x00' in file_path or any(ord(ch) < 32 for ch in file_path):
        verbose_print(f"[-] Control character detected in path: {file_path!r}")
        return None

    # SMB paths are not URLs: decoding every percent escape changes legitimate
    # remote names such as ``100%20complete.txt``.  Decode only for traversal
    # validation, then preserve the original path for SMB operations.
    decoded_path = unquote(file_path).replace('\\', '/').strip()
    if (
        any(ord(character) < 32 for character in decoded_path)
        or decoded_path.startswith('/')
        or re.match(r'^[A-Za-z]:', decoded_path)
    ):
        verbose_print(f"[-] Encoded unsafe path detected: {file_path}")
        return None
    decoded_parts = [part for part in decoded_path.split('/') if part not in ('', '.')]
    if any(part == '..' for part in decoded_parts):
        verbose_print(f"[-] Path traversal attempt detected: {file_path}")
        return None
    normalized_path = file_path.replace('\\', '/').strip()

    # Check for absolute paths (should not start with drive letters or root)
    if normalized_path.startswith(('/', '\\')) or re.match(r'^[A-Za-z]:', normalized_path):
        verbose_print(f"[-] Absolute path detected: {file_path}")
        return None

    parts = [part for part in normalized_path.split('/') if part not in ('', '.')]
    if any(part == '..' for part in parts):
        verbose_print(f"[-] Path traversal attempt detected: {file_path}")
        return None

    return '/'.join(parts)

def _safe_ip_dirname(ip: str) -> str:
    """Filesystem-safe segment for a host IP (IPv4 or IPv6)."""
    return re.sub(r'[^\w\-.]', '_', ip.replace(':', '_'))


def _get_safe_output_path(normalized_path: str, share: str, ip: str) -> Tuple[str, str]:
    """
    Get safe output path for downloaded file.
    
    Args:
        normalized_path: Normalized file path
        ip: IP address of host
        
    Returns:
        Tuple of (absolute_output_path, relative_output_path)
    """
    base = context.output_dir
    safe_ip = _safe_ip_dirname(ip)
    out_dir = os.path.join(base, 'out_download', safe_ip)
    os.makedirs(out_dir, exist_ok=True)
    
    safe_share = re.sub(r'[^\w\-_\.]', '_', (share or '').strip()) or 'share'
    safe_share = safe_share[:40]
    safe_path_part = re.sub(r'[^\w\-_\.]', '_', normalized_path.replace('/', '_').replace('\\', '_'))
    safe_path_part = safe_path_part[:140] or 'file'
    unique_key = f"{share}|{normalized_path}".encode("utf-8", errors="ignore")
    short_hash = hashlib.sha1(unique_key).hexdigest()[:10]
    safe_filename = f"{safe_share}__{safe_path_part}__{short_hash}"
    out_path = os.path.join(out_dir, safe_filename)
    relative_path = os.path.join(safe_ip, safe_filename)
    
    return out_path, relative_path


def _existing_download_is_complete(out_path: str, expected_size: Optional[int]) -> bool:
    """Return True only for a regular, non-symlink file of the expected size."""
    try:
        if os.path.islink(out_path) or not os.path.isfile(out_path):
            return False
        return expected_size is None or os.path.getsize(out_path) == expected_size
    except OSError:
        return False


def _atomic_write_bytes(out_path: str, content: bytes) -> None:
    """Write sensitive evidence atomically with owner-only permissions."""
    fd, temp_path = tempfile.mkstemp(prefix='.jesur-', dir=os.path.dirname(out_path))
    try:
        with os.fdopen(fd, 'wb') as out_file:
            out_file.write(content)
        os.replace(temp_path, out_path)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass

def download_file_with_fallback(
    conn: Any,
    share: str,
    file_path: str,
    ip: str,
    file_size: Optional[int] = None,
    content: Optional[bytes] = None,
    timeout: int = TIMEOUT_SETTINGS['file_read']
) -> Optional[str]:
    """
    Download file with multiple fallback strategies.
    
    Args:
        conn: SMB connection object
        share: Share name
        file_path: Path to file on SMB share
        ip: IP address of host
        file_size: Size of file in bytes (optional)
        content: Pre-read file content (optional, used as fallback)
        timeout: Connection timeout in seconds
        
    Returns:
        Relative path to downloaded file, or None if download failed
    """
    # Strategy 1: Sanitize path
    normalized_path = _sanitize_path(file_path)
    if not normalized_path:
        verbose_print(f"[-] Invalid path detected: {file_path}")
        return None
    
    # Strategy 2: Get output path
    out_path, relative_path = _get_safe_output_path(normalized_path, share, ip)
    
    # Strategy 3: Reuse only a complete regular file. Older interrupted runs
    # may have left a partial target behind.
    if _existing_download_is_complete(out_path, file_size):
        return relative_path
    
    if shutdown_flag.is_set():
        return None

    from jesur.core import context
    budget = getattr(context, 'scan_budget', None)
    reserved_download = 0
    if budget is not None and budget.remaining('bytes_downloaded') is not None:
        if file_size is None:
            verbose_print(f"[*] Skipping download with unknown size under a global budget: {file_path}")
            return None
        if not budget.reserve_exact('bytes_downloaded', file_size):
            verbose_print(f"[*] Global download budget cannot fit {file_path} ({file_size} bytes)")
            return None
        reserved_download = file_size

    def commit_download() -> str:
        nonlocal reserved_download
        reserved_download = 0
        return relative_path
    
    # Strategy 4: Use provided content only when metadata proves it is complete.
    # read_file_content may intentionally return partial bytes after a transport
    # failure, and those bytes must never be presented as a complete download.
    if content is not None and file_size is not None and len(content) == file_size:
        try:
            _atomic_write_bytes(out_path, content)
            verbose_print(f"[+] Saved file from content: {out_path}")
            return commit_download()
        except OSError as e:
            verbose_print(f"[-] File system error saving content: {type(e).__name__}")
        except Exception as e:
            verbose_print(f"[-] Unexpected error saving content: {type(e).__name__}: {str(e)}")
    
    # Strategy 5: Direct download with retry
    try:
        # Adjust timeout for large files
        if file_size and file_size > LARGE_FILE_THRESHOLD:
            download_timeout = max(timeout, TIMEOUT_LARGE_FILE)
            verbose_print(f"[*] Large file detected ({file_size} bytes), using extended timeout: {download_timeout}s")
        else:
            download_timeout = timeout
        
        from jesur.core.constants import RETRY_MAX_ATTEMPTS, RETRY_BASE_DELAY
        @retry_on_failure(max_attempts=RETRY_MAX_ATTEMPTS, base_delay=RETRY_BASE_DELAY)
        def _download_with_timeout():
            fd, temp_path = tempfile.mkstemp(prefix='.jesur-', dir=os.path.dirname(out_path))
            try:
                with os.fdopen(fd, 'wb') as out_file:
                    result = conn.retrieveFile(
                        share, normalized_path, out_file, timeout=download_timeout
                    )
                actual_size = os.path.getsize(temp_path)
                if isinstance(result, tuple) and len(result) >= 2 and result[1] != actual_size:
                    raise OSError(
                        f"SMB download byte count mismatch: wrote {actual_size}, reported {result[1]}"
                    )
                if file_size is not None and actual_size != file_size:
                    raise OSError(
                        f"Incomplete SMB download: expected {file_size} bytes, got {actual_size}"
                    )
                os.replace(temp_path, out_path)
                return relative_path
            finally:
                try:
                    os.unlink(temp_path)
                except FileNotFoundError:
                    pass
        
        downloaded_path = _download_with_timeout()
        if downloaded_path:
            return commit_download()
    except (ConnectionError, TimeoutError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Network error downloading file {file_path}: {e}")
    except Exception as e:
        from jesur.utils.logger import log_error
        log_error(f"Unexpected error downloading file {file_path}: {e}", exc_info=True)
    
    # Strategy 6: Try reading content and saving
    try:
        file_content = read_file_content(
            conn, share, file_path, file_size=file_size
        )
        if (
            file_content is not None
            and file_size is not None
            and len(file_content) == file_size
        ):
            _atomic_write_bytes(out_path, file_content)
            verbose_print(f"[+] Saved file after re-read: {out_path}")
            return commit_download()
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Error reading/saving file {file_path}: {e}")
    
    if reserved_download and budget is not None:
        budget.release('bytes_downloaded', reserved_download)
    return None

def download_sensitive_file(
    conn: Any,
    share: str,
    file_path: str,
    ip: str,
    timeout: int = TIMEOUT_SETTINGS['file_read'],
    file_size: Optional[int] = None
) -> Optional[str]:
    """
    Download sensitive file - wrapper for backward compatibility.
    
    Args:
        conn: SMB connection object
        share: Share name
        file_path: Path to file on SMB share
        ip: IP address of host
        timeout: Connection timeout in seconds
        file_size: Size of file in bytes (optional)
        
    Returns:
        Relative path to downloaded file, or None if download failed
    """
    return download_file_with_fallback(conn, share, file_path, ip, file_size=file_size, timeout=timeout)


def _connection_security_metadata(conn: Any, ip: str, port: int) -> Dict[str, Any]:
    """Capture security properties exposed by pysmb after negotiation."""
    using_smb2 = bool(getattr(conn, 'isUsingSMB2', False))
    security_mode = int(getattr(conn, 'security_mode', 0) or 0)
    signing_enabled_mask = 0x01 if using_smb2 else 0x04
    signing_required_mask = 0x02 if using_smb2 else 0x08
    signing_required = bool(security_mode & signing_required_mask)
    signing_active = bool(getattr(conn, 'is_signing_active', False))
    signing_supported = (
        bool(security_mode & signing_enabled_mask) or signing_required or signing_active
    )
    ntlm_v2 = bool(getattr(conn, 'use_ntlm_v2', False))
    return {
        'ip': ip,
        'port': port,
        'transport': 'direct_tcp' if port == 445 else 'netbios',
        'protocol': 'SMB2+' if using_smb2 else 'SMB1',
        'signing_supported': signing_supported,
        'signing_required': signing_required,
        'signing_active': signing_active,
        # pysmb does not expose the negotiated SMB 3 encryption capability.
        'encryption': 'unknown',
        'ntlm_version': 'NTLMv2' if ntlm_v2 else 'NTLMv1',
        'risk': (
            'high' if not using_smb2 or not ntlm_v2 else
            'medium' if not signing_required else
            'informational'
        ),
    }

def scan_share(
    conn: Any,
    share_name: str,
    path: str,
    ip: str,
    local_stats: Dict[str, int],
    local_results: List[Dict[str, Any]],
    local_files: List[Dict[str, Any]],
    timeout: int = TIMEOUT_SETTINGS['operation'],
    _visited_paths: Optional[Set[str]] = None,
    _depth: int = 0,
    _max_depth: Optional[int] = None,
    _progress_callback: Optional[Callable[..., None]] = None,
    _directory_callback: Optional[Callable[[str, int], None]] = None,
) -> None:
    """
    Recursively scan SMB share for files and sensitive content.
    
    Args:
        conn: SMB connection object
        share_name: Name of the share to scan
        path: Current path within share (use "/" for root)
        ip: IP address of the host
        local_stats: Thread-local statistics dictionary
        local_results: Thread-local results list for sensitive findings
        local_files: Thread-local files list
        timeout: Operation timeout in seconds
        
    Returns:
        None (modifies local_stats, local_results, local_files in place)
    """
    if shutdown_flag.is_set() or worker_should_stop():
        return

    if _depth > MAX_DIRECTORY_DEPTH:
        verbose_print(
            f"[*] Skipping directory tree deeper than {MAX_DIRECTORY_DEPTH}: {path}"
        )
        return

    if _visited_paths is None:
        _visited_paths = set()
    # Preserve case for Samba shares configured as case-sensitive. Exact path
    # repeats are still rejected, and the depth limit bounds alias cycles.
    path_key = (normalize_smb_path(path) or '').strip('\\')
    if path_key in _visited_paths:
        verbose_print(f"[*] Skipping repeated directory path: {path}")
        return
    _visited_paths.add(path_key)

    # Get filters from context
    from jesur.core import context
    filters = getattr(context, 'scan_filters', {})

    smb_path = path.replace('\\', '/')
    if smb_path.startswith('/'): smb_path = smb_path.lstrip('/')
    
    display_path = normalize_smb_path(path) if path != '/' else ''
    scan_status.update(share=share_name, action="Listing directory", path=display_path if display_path else 'root')
    
    try:
        if shutdown_flag.is_set():
            return
        list_path = '' if not smb_path or smb_path == '/' else smb_path
        files = conn.listPath(share_name, list_path, timeout=TIMEOUT_SETTINGS['dir_list'])
        entries = [entry for entry in (files or []) if entry.filename not in ('.', '..')]
        nested_directories = [entry for entry in entries if entry.isDirectory]
        listed_files = [entry for entry in entries if not entry.isDirectory]

        for file in listed_files:
            if shutdown_flag.is_set() or worker_should_stop():
                break
            
            # Paths
            if not smb_path or smb_path == '/':
                smb_file_path = file.filename
            else:
                smb_file_path = f"{smb_path}/{file.filename}"
            
            display_file_path = normalize_smb_path(smb_file_path.replace('/', '\\'))
            file_extension = os.path.splitext(file.filename)[1].lower()

            # Apply filename pattern filter to files only. Directories must remain
            # traversable so matching files below non-matching folders are found.
            if filters.get('filename_pattern'):
                if not filters['filename_pattern'].search(file.filename):
                    from jesur.utils.logger import log_debug
                    log_debug(f"Skipping {file.filename} (pattern mismatch)")
                    continue

            file_size = int(getattr(file, 'file_size', 0) or 0)
            sensitive_type = _sensitive_type_for_file(
                file.filename, display_file_path, file_extension
            )
            is_sensitive = bool(sensitive_type)

            # Apply extension filters (skip directories).
            # Default: all extensions are scanned; use --include-ext / --exclude-ext to narrow.
            # .txt is only skipped if explicitly excluded or not listed when --include-ext is set.
            if filters.get('include_ext'):
                if file_extension.lstrip('.') not in filters['include_ext']:
                    continue

            if filters.get('exclude_ext'):
                ext_normalized = file_extension.lstrip('.')
                if ext_normalized in filters['exclude_ext']:
                    verbose_print(f"[*] Skipping {file.filename} (excluded extension: .{ext_normalized})")
                    continue

            # Size filters apply to ordinary files. Named credential artifacts
            # (ntds.dit, NTUSER.DAT, KeePass DBs) are still recorded.
            if file_size < filters.get('min_size', 0) and not is_sensitive:
                continue
            if file_size > filters.get('max_size', DEFAULT_MAX_FILE_SIZE) and not is_sensitive:
                verbose_print(f"[*] Skipping {file.filename} (too large: {file_size} bytes)")
                continue

            # Check if content reading should be skipped due to size
            skip_content_read = False
            if file_size > filters.get('max_read_bytes', DEFAULT_MAX_READ_BYTES):
                verbose_print(f"[*] Skipping content read for {file.filename} (size {file_size} > max_read_bytes)")
                skip_content_read = True

            # File Processing
            file_info = {
                'ip': ip,
                'share': share_name,
                'path': display_file_path,
                'size': file_size,
                'create_time': _format_smb_timestamp(getattr(file, 'create_time', None)),
                'last_write_time': _format_smb_timestamp(getattr(file, 'last_write_time', None)),
                'show_full_path': False
            }
            local_files.append(file_info)
            local_stats['files_scanned'] += 1

            downloaded = None
            download_counted = False
            sensitive_file_recorded = False
            sensitive_result = None
            download_policy = filters.get('download_policy', 'findings')

            if is_sensitive:
                # sensitive_type already determined above
                if not sensitive_type:
                    sensitive_type = 'Sensitive File'
                severity = _severity_for_sensitive_file(sensitive_type)

                local_stats['sensitive_files_found'] += 1

                match_text = f'Found {sensitive_type}'
                if skip_content_read:
                    match_text += ' (content not analyzed: size exceeds max_read_bytes)'

                sensitive_result = {
                    'category': 'sensitive_file',
                    'match': match_text,
                    'ip': ip,
                    'share': share_name,
                    'path': display_file_path,
                    'file_type': sensitive_type,
                    'severity': severity,
                    'show_full_path': False,
                    'downloaded_file': downloaded
                }
                local_results.append(sensitive_result)
                file_info['file_type'] = sensitive_type
                file_info['severity'] = severity
                sensitive_file_recorded = True
                print_finding("SENSITIVE_FILE", match_text, f"\\\\{ip}\\{share_name}\\{display_file_path}")

            # Skip binary files unless they're sensitive
            if (file_extension in BINARY_EXTENSIONS and not is_sensitive) or (file_size > DEFAULT_MAX_FILE_SIZE and not is_sensitive):
                continue

            # Read file content if not skipped
            content = None
            if not skip_content_read:
                scan_status.update(share=share_name, action="Reading file", path=display_file_path)
                content = read_file_content(
                    conn,
                    share_name,
                    smb_file_path,
                    file_size=file_size,
                )
                if content:
                    local_stats['bytes_read'] += len(content)
                elif file_size > 0 and not worker_should_stop():
                    budget = getattr(context, 'scan_budget', None)
                    budget_exhausted = (
                        budget is not None
                        and budget.remaining('bytes_read') == 0
                    )
                    if not budget_exhausted:
                        local_stats['content_read_failures'] = (
                            local_stats.get('content_read_failures', 0) + 1
                        )

            # Process content if available
            if content:
                ftype = get_file_type(content)
                file_info['file_type'] = ftype

                if not is_sensitive:
                    if 'application/x-executable' in ftype:
                        continue
                    # Magic often labels .txt as octet-stream; still scan text-like extensions
                    if 'octet-stream' in ftype.lower():
                        scan_archive = bool(filters.get('scan_archives')) and (
                            file_extension.lower() in {'.zip', '.tar', '.tgz', '.gz'}
                        )
                        if file_extension.lower() not in TEXT_EXTENSIONS_FOR_CONTENT_SCAN and not scan_archive:
                            continue

                matches = check_sensitive_patterns(
                    content,
                    ftype,
                    ip,
                    filename=file.filename,
                    archive_limits=filters,
                )
                if matches:
                    full_path = f"\\\\{ip}\\{share_name}\\{display_file_path}"
                    print_section("Sensitive Content Detected")
                    quiet_print(f"  {Colors.CYAN}📍 File:{Colors.RESET} {Colors.WHITE}{Colors.BOLD}{full_path}{Colors.RESET}")
                    quiet_print(f"  {Colors.CYAN}📋 Type:{Colors.RESET} {Colors.WHITE}{ftype}{Colors.RESET}")

                    # Download file once for all matches (avoid multiple downloads of same file)
                    if downloaded is None and download_policy != 'none':
                        downloaded = download_file_with_fallback(conn, share_name, smb_file_path, ip, file_size=file_size, content=content)
                    if downloaded and not download_counted:
                        local_stats['files_downloaded'] += 1
                        download_counted = True
                    elif download_policy != 'none' and not downloaded:
                        verbose_print(f"[!] WARNING: Could not download file {smb_file_path} - Open File button will not appear")

                    local_stats['sensitive_content_found'] += len(matches)
                    # Count unique sensitive files, not every category attached to the same file.
                    if not sensitive_file_recorded:
                        local_stats['sensitive_files_found'] += 1
                        sensitive_file_recorded = True

                    for match in matches:
                        print_finding(match['category'], match['match'])
                        match.update({
                            'ip': ip,
                            'share': share_name,
                            'path': display_file_path,
                            'file_type': ftype,
                            'severity': match.get('severity', 'Medium'),
                            'show_full_path': False,
                            'downloaded_file': downloaded
                        })
                        local_results.append(match)
                    quiet_print("")

            # Download a filename-sensitive file even when its content has no
            # regex matches. Deferring this until after content analysis lets
            # small files reuse the already-read complete bytes and avoids a
            # second SMB transfer.
            if is_sensitive and downloaded is None and download_policy != 'none':
                downloaded = download_file_with_fallback(
                    conn,
                    share_name,
                    smb_file_path,
                    ip,
                    file_size=file_size,
                    content=content,
                )
                if downloaded and not download_counted:
                    local_stats['files_downloaded'] += 1
                    download_counted = True

            if download_policy == 'all' and downloaded is None:
                downloaded = download_file_with_fallback(
                    conn,
                    share_name,
                    smb_file_path,
                    ip,
                    file_size=file_size,
                    content=content,
                )
                if downloaded and not download_counted:
                    local_stats['files_downloaded'] += 1
                    download_counted = True

            if sensitive_result is not None:
                sensitive_result['downloaded_file'] = downloaded

            if _progress_callback is not None:
                _progress_callback(local_stats, local_results, local_files)
            else:
                update_partial_snapshot(
                    stats=local_stats,
                    results=local_results,
                    files=local_files,
                )

        if _directory_callback is not None:
            for directory in nested_directories:
                if not smb_path or smb_path == '/':
                    child_path = directory.filename
                else:
                    child_path = f"{smb_path}/{directory.filename}"
                _directory_callback(child_path, _depth + 1)
            return

        if _max_depth is not None and _depth >= _max_depth:
            return

        for directory in nested_directories:
            if shutdown_flag.is_set() or worker_should_stop():
                break
            if not smb_path or smb_path == '/':
                smb_dir_path = directory.filename
            else:
                smb_dir_path = f"{smb_path}/{directory.filename}"
            scan_share(
                conn,
                share_name,
                smb_dir_path,
                ip,
                local_stats,
                local_results,
                local_files,
                timeout,
                _visited_paths,
                _depth + 1,
                _max_depth,
                _progress_callback,
                _directory_callback,
            )

    except ProtocolError:
        # Directory traversal must stop using a session after a decode failure.
        raise
    except (ConnectionError, TimeoutError, OSError) as e:
        local_stats['directory_errors'] = local_stats.get('directory_errors', 0) + 1
        from jesur.utils.logger import log_debug
        log_debug(f"Network error scanning share {share_name}: {compact_exception_message(e)}")
    except Exception as e:
        local_stats['directory_errors'] = local_stats.get('directory_errors', 0) + 1
        from jesur.utils.logger import log_debug, log_error
        compact_msg = compact_exception_message(e)
        transient_scan_errors = {"NotConnectedError", "SMBTimeout"}
        if type(e).__name__ in transient_scan_errors:
            log_debug(f"Transient scan error on share {share_name}: {compact_msg}")
        elif type(e).__name__ == "AttributeError" and "NoneType" in str(e) and "recv" in str(e):
            # Connection dropped mid-read in pysmb internals; treat as transient transport issue.
            log_debug(f"Transient socket state on share {share_name}: {compact_msg}")
        elif type(e).__name__ == "OperationFailure" and "Unable to open directory" in str(e):
            # Common permission-denied case on protected SMB directories (e.g. SYSVOL\\DfsrPrivate).
            log_debug(f"Skipping inaccessible directory on share {share_name}: {compact_msg}")
        else:
            log_error(f"Unexpected error scanning share {share_name}: {compact_msg}")


def _empty_file_scan_stats() -> Dict[str, int]:
    """Return counters owned by one intra-host subtree worker."""
    return {
        'hosts_with_smb': 0,
        'shares_found': 0,
        'readable_shares': 0,
        'writable_shares': 0,
        'files_scanned': 0,
        'sensitive_files_found': 0,
        'sensitive_content_found': 0,
        'bytes_read': 0,
        'files_downloaded': 0,
        'content_read_failures': 0,
        'directory_errors': 0,
    }


def scan_share_parallel(
    conn: Any,
    share_name: str,
    ip: str,
    local_stats: Dict[str, int],
    local_results: List[Dict[str, Any]],
    local_files: List[Dict[str, Any]],
    *,
    username: str,
    password: str,
    domain: str,
    is_direct_tcp: bool,
    per_host_workers: int,
    lm_hash: Optional[str] = None,
    nt_hash: Optional[str] = None,
) -> None:
    """Scan directories from a shared work queue using independent sessions."""
    worker_limit = max(1, int(per_host_workers))
    if worker_limit <= 1:
        scan_share(
            conn, share_name, "/", ip, local_stats, local_results, local_files
        )
        return

    # Walk a single-child prefix on the existing session. There is no useful
    # parallel work until a branch is found, and this avoids opening idle SMB
    # sessions for a flat or chain-shaped share.
    seen_paths = {'/'}
    seen_lock = threading.Lock()
    frontier: List[Tuple[str, int]] = [('/', 0)]
    while len(frontier) == 1 and not shutdown_flag.is_set() and not worker_should_stop():
        current_path, current_depth = frontier.pop()
        discovered: List[Tuple[str, int]] = []

        def collect_child(child_path: str, child_depth: int) -> None:
            path_key = (normalize_smb_path(child_path) or '').strip('\\')
            if path_key not in seen_paths:
                seen_paths.add(path_key)
                discovered.append((child_path, child_depth))

        scan_share(
            conn,
            share_name,
            current_path,
            ip,
            local_stats,
            local_results,
            local_files,
            _depth=current_depth,
            _directory_callback=collect_child,
        )
        frontier = discovered

    if not frontier or shutdown_flag.is_set() or worker_should_stop():
        update_partial_snapshot(
            stats=local_stats,
            results=local_results,
            files=local_files,
            force=True,
        )
        return

    directory_queue: Queue = Queue()
    for item in frontier:
        directory_queue.put(item)
    worker_count = worker_limit
    merge_lock = threading.Lock()
    protocol_failed = threading.Event()
    protocol_error: Optional[ProtocolError] = None

    def merge_subtree(
        subtree_stats: Dict[str, int],
        subtree_results: List[Dict[str, Any]],
        subtree_files: List[Dict[str, Any]],
    ) -> None:
        with merge_lock:
            for key, value in subtree_stats.items():
                if key in local_stats:
                    local_stats[key] += value
            local_results.extend(subtree_results)
            local_files.extend(subtree_files)
            for key in subtree_stats:
                subtree_stats[key] = 0
            subtree_results.clear()
            subtree_files.clear()
            update_partial_snapshot(
                stats=local_stats,
                results=local_results,
                files=local_files,
            )

    def enqueue_directory(child_path: str, child_depth: int) -> None:
        path_key = (normalize_smb_path(child_path) or '').strip('\\')
        with seen_lock:
            if (
                protocol_failed.is_set()
                or path_key in seen_paths
                or child_depth > MAX_DIRECTORY_DEPTH
            ):
                return
            seen_paths.add(path_key)
            directory_queue.put((child_path, child_depth))

    def directory_worker(worker_conn: Any) -> None:
        nonlocal protocol_error
        worker_stats = _empty_file_scan_stats()
        worker_results: List[Dict[str, Any]] = []
        worker_files: List[Dict[str, Any]] = []
        while True:
            item = directory_queue.get()
            try:
                if item is None:
                    return
                directory_path, directory_depth = item
                if protocol_failed.is_set() or shutdown_flag.is_set() or worker_should_stop():
                    continue
                scan_share(
                    worker_conn,
                    share_name,
                    directory_path,
                    ip,
                    worker_stats,
                    worker_results,
                    worker_files,
                    _depth=directory_depth,
                    _progress_callback=merge_subtree,
                    _directory_callback=enqueue_directory,
                )
                merge_subtree(worker_stats, worker_results, worker_files)
            except ProtocolError as e:
                with seen_lock:
                    if protocol_error is None:
                        protocol_error = e
                        protocol_failed.set()
                # Keep draining the queue so the coordinator can join all workers.
            except Exception as e:
                from jesur.utils.logger import log_error
                log_error(
                    f"Directory worker failed on {ip}/{share_name}: "
                    f"{compact_exception_message(e)}"
                )
            finally:
                directory_queue.task_done()

    def pooled_directory_worker() -> None:
        if protocol_failed.is_set():
            return
        worker_conn = connection_pool.get_connection(
            ip,
            username,
            password,
            domain,
            is_direct_tcp=is_direct_tcp,
            timeout=TIMEOUT_SETTINGS['connection'],
            lm_hash=lm_hash,
            nt_hash=nt_hash,
        )
        if worker_conn is None:
            return
        try:
            directory_worker(worker_conn)
        finally:
            connection_pool.release_connection(
                ip,
                username,
                domain,
                password,
                lm_hash,
                nt_hash,
            )

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        # The already-authenticated session participates as one worker; only
        # worker_count - 1 extra SMB connections are opened.
        futures = [executor.submit(directory_worker, conn)]
        futures.extend(
            executor.submit(pooled_directory_worker)
            for _ in range(worker_count - 1)
        )
        directory_queue.join()
        for _ in range(worker_count):
            directory_queue.put(None)
        for future in futures:
            try:
                future.result()
            except Exception as e:
                from jesur.utils.logger import log_error
                log_error(
                    f"Subtree worker failed on {ip}/{share_name}: "
                    f"{compact_exception_message(e)}"
                )

    if protocol_error is not None:
        raise protocol_error

    update_partial_snapshot(
        stats=local_stats,
        results=local_results,
        files=local_files,
        force=True,
    )

def scan_host(
    ip: str,
    target_share: Optional[str] = None,
    list_shares_only: bool = False,
    username: str = "guest",
    password: str = "",
    domain: str = "WORKGROUP",
    lm_hash: Optional[str] = None,
    nt_hash: Optional[str] = None,
    per_host_workers: int = 1,
) -> Dict[str, Any]:
    """
    Scan a single host for SMB shares and files.
    
    Args:
        ip: IP address to scan
        target_share: Optional specific share to scan (None = all shares)
        list_shares_only: If True, only list shares without scanning contents
        username: SMB username
        password: SMB password
        domain: SMB domain/workgroup
        lm_hash: LM hash for pass-the-hash authentication (optional)
        nt_hash: NT hash for pass-the-hash authentication (optional)
        per_host_workers: Independent SMB sessions used for directory subtrees
        
    Returns:
        Dictionary with scan data plus a credential-safe authentication status.
    """
    # Thread-local stats to avoid race conditions
    local_stats = {
        'hosts_with_smb': 0,
        'shares_found': 0,
        'readable_shares': 0,
        'writable_shares': 0,
        'files_scanned': 0,
        'sensitive_files_found': 0,
        'sensitive_content_found': 0,
        'bytes_read': 0,
        'files_downloaded': 0,
        'content_read_failures': 0,
        'directory_errors': 0,
    }
    
    # Thread-local results and files lists
    local_results: List[Dict[str, Any]] = []
    local_files: List[Dict[str, Any]] = []
    security_metadata: Dict[str, Any] = {}
    scan_error: Optional[str] = None
    auth_failed = False
    active_share: Optional[str] = None
    
    scan_status.update(ip=ip, action="Scanning ports...")
    
    from jesur.core.constants import SMB_PORT_DIRECT, SMB_PORT_NETBIOS
    available_port = None
    for port in [SMB_PORT_DIRECT, SMB_PORT_NETBIOS]:
        if check_port(ip, port, timeout=TIMEOUT_SETTINGS['port_scan']):
            available_port = port
            break
            
    if not available_port:
        verbose_print(f"[-] No SMB ports open on {ip}")
        return {
            'stats': local_stats,
            'results': [],
            'files': [],
            'security': security_metadata,
        }

    scan_status.update(action="Authenticating...")
    
    if lm_hash or nt_hash:
        # Pass hashes separately; connection pool handles NTLMv1 setup
        password = password or ""

    try:
        conn = connection_pool.get_connection(
            ip, username, password, domain,
            is_direct_tcp=(available_port == 445),
            timeout=3,
            lm_hash=lm_hash,
            nt_hash=nt_hash
        )
        
        if conn:
            try:
                security_metadata = _connection_security_metadata(conn, ip, available_port)
                update_partial_snapshot(security=security_metadata, force=True)
                scan_status.update(action="Listing shares...")
                if shutdown_flag.is_set() or worker_should_stop():
                    return {
                        'stats': local_stats,
                        'results': local_results,
                        'files': local_files,
                        'security': security_metadata,
                    }
                
                shares = conn.listShares(timeout=TIMEOUT_SETTINGS['share_list'])
                local_stats['hosts_with_smb'] = 1
                
                if shares:
                    local_stats['shares_found'] = len(shares)
                    quiet_print(f"\n[*] SMB Shares found: {ip}")
                    quiet_print(f"[+] Connection successful: {username}@{domain}")
                    verbose_print(f"\n[*] Share List ({ip}):", force=True)
                    verbose_print("-" * 60, force=True)
                    verbose_print(f"{'Share Name':<20} {'Type':<15} {'Read':<8} {'Write':<8} {'Comments':<30}", force=True)
                    verbose_print("-" * 60, force=True)
                    
                    # Get filters from context
                    from jesur.core import context
                    filters = getattr(context, 'scan_filters', {})
                    
                    excluded_shares_upper = {
                        s.upper() for s in filters.get('exclude_shares', set())
                    }
                    for share in shares:
                        if shutdown_flag.is_set() or worker_should_stop():
                            break
                        share_type = "Disk" if share.type == 0 else "Printer" if share.type == 1 else "IPC"
                        share_upper = share.name.upper()

                        # Hard safety rule: never scan IPC$ and PRINT$.
                        if share_upper in ALWAYS_EXCLUDED_SHARES:
                            verbose_print(f"[*] Skipping always-excluded share: {share.name}")
                            continue
                        
                        # Check if share should be excluded (Case-Insensitive)
                        if share_upper in excluded_shares_upper:
                            verbose_print(f"[*] Skipping excluded share: {share.name}")
                            continue
                        
                        if target_share and share.name.lower() != target_share.lower():
                            continue
                        
                        if share.type == 0: # Disk
                            active_share = share.name
                            scan_status.update(share=share.name, action="Checking permissions...")
                            perms = check_share_permissions(conn, share.name, local_stats, timeout=5)
                            verbose_print(f"{share.name:<20} {share_type:<15} {'Yes' if perms['read'] else 'No':<8} {'Yes' if perms['write'] else 'No':<8} {share.comments:<30}", force=True)
                            
                            if perms['read'] and not list_shares_only:
                                scan_status.update(action="Scanning contents...")
                                scan_share_parallel(
                                    conn,
                                    share.name,
                                    ip,
                                    local_stats,
                                    local_results,
                                    local_files,
                                    username=username,
                                    password=password,
                                    domain=domain,
                                    is_direct_tcp=(available_port == 445),
                                    per_host_workers=per_host_workers,
                                    lm_hash=lm_hash,
                                    nt_hash=nt_hash,
                                )
                                update_partial_snapshot(
                                    stats=local_stats,
                                    results=local_results,
                                    files=local_files,
                                    security=security_metadata,
                                    force=True,
                                )
                        else:
                            verbose_print(f"{share.name:<20} {share_type:<15} {'-':<8} {'-':<8} {share.comments:<30}", force=True)
                else:
                    verbose_print(f"[-] No shares found on {ip}")
            finally:
                # Release connection with auth info for proper key matching
                connection_pool.release_connection(ip, username, domain, password, lm_hash, nt_hash)
        else:
            # Propagate authentication rejection to the parent process. Printing
            # only in this disposable worker made the failure disappear in quiet
            # mode and caused the parent to count the host as successful.
            scan_error = f"Failed to authenticate as {username}@{domain}"
            auth_failed = True
    except ProtocolError as e:
        from jesur.utils.logger import log_error
        local_stats['directory_errors'] += 1
        location = f"{ip}/{active_share}" if active_share else ip
        scan_error = f"Scan stopped after SMB protocol error on {location}: {compact_exception_message(e)}"
        log_error(scan_error)
    except (ConnectionError, TimeoutError, OSError) as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Network error scanning {ip}: {compact_exception_message(e)}")
    except Exception as e:
        from jesur.utils.logger import log_debug, log_error
        compact_msg = compact_exception_message(e)
        if type(e).__name__ == "OperationFailure" and "Unable to locate Server Service RPC endpoint" in str(e):
            # Some hosts expose SMB transport but not server service endpoint for share enumeration.
            log_debug(f"Share enumeration endpoint unavailable on {ip}: {compact_msg}")
        else:
            log_error(f"Unexpected error scanning {ip}: {compact_msg}")
    
    update_partial_snapshot(
        stats=local_stats,
        results=local_results,
        files=local_files,
        security=security_metadata,
        force=True,
    )
    incomplete_operations = (
        local_stats.get('content_read_failures', 0)
        + local_stats.get('directory_errors', 0)
    )
    if incomplete_operations and not scan_error:
        scan_error = (
            f"Scan incomplete after retries: {incomplete_operations} "
            "SMB operation(s) could not be completed"
        )
    # Return stats, results, and files
    return {
        'stats': local_stats,
        'results': local_results,
        'files': local_files,
        'security': security_metadata,
        'error': scan_error,
        'auth_failed': auth_failed,
        'partial': bool(incomplete_operations),
    }
