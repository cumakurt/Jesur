"""
JESUR - Enhanced SMB Share Scanner
Main application module

Developer: Cuma Kurt
GitHub: https://github.com/cumakurt/Jesur
LinkedIn: https://www.linkedin.com/in/cuma-kurt-34414917/
Version: 2.1.0
"""
import sys
import os
import argparse
import hashlib
import signal
import sqlite3
import time
import ipaddress
import json
import traceback
import re
import logging
import configparser
import getpass
import math
import multiprocessing
import uuid
from typing import Any, Dict, Iterable, List, Optional, Set, Union
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

# Suppress pysmb debug messages
logging.getLogger('SMB').setLevel(logging.ERROR)
logging.getLogger('SMB.SMBConnection').setLevel(logging.ERROR)
logging.getLogger('nmb.NetBIOS').setLevel(logging.ERROR)

from jesur.core import context
from jesur.core.context import shutdown_flag, scan_status, scan_stats, results, all_files
from jesur.utils.common import Colors, print_header, print_section, format_bytes, format_duration, quiet_print, verbose_print
from jesur.utils.geo import list_country_codes, get_country_ip_ranges
from jesur.reporting.generator import save_results
from jesur.reporting.exporter import export_to_json, export_to_csv, get_export_filenames, export_statistics
from jesur.utils.files import resolve_path_within

# Global for tracking Ctrl+C press count
_shutdown_count = 0
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, 'jesur.conf')
DEFAULT_ADMIN_SHARES = frozenset({'IPC$', 'ADMIN$', 'C$', 'D$', 'E$'})


def str_to_bool(val):
    if isinstance(val, bool):
        return val
    normalized = str(val).strip().lower()
    if normalized in {'1', 'true', 'yes', 'y', 'on'}:
        return True
    if normalized in {'0', 'false', 'no', 'n', 'off', ''}:
        return False
    raise ValueError(f"Invalid boolean value: {val}")


def safe_output_name(name: str) -> str:
    """
    Sanitize output base name to a safe filename segment.
    Allows only letters, digits, dot, underscore and dash.
    """
    if not isinstance(name, str):
        return "jesur"
    cleaned = os.path.basename(name.strip())
    cleaned = re.sub(r'[^A-Za-z0-9._-]+', '_', cleaned)
    cleaned = cleaned.strip('._-')
    return cleaned or "jesur"


def load_config(config_path: str) -> Dict[str, Any]:
    """
    Load configuration from INI file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Dictionary containing configuration values
    """
    # Credentials and tokens commonly contain '%' (for example URL-encoded
    # passwords).  BasicInterpolation treats those characters as format
    # directives and can reject an otherwise valid configuration.
    cfg = configparser.ConfigParser(interpolation=None)
    if not os.path.exists(config_path):
        return {}
    try:
        with open(config_path, 'r', encoding='utf-8') as config_file:
            cfg.read_file(config_file)
    except UnicodeError as e:
        raise ValueError(f"Configuration file must be valid UTF-8: {config_path}") from e
    conf: Dict[str, Any] = {}

    def optional(value):
        if value is None:
            return None
        if isinstance(value, str) and value.strip() == '':
            return None
        return value

    def safe_getint(section, key: str, fallback=None):
        # SectionProxy.get() names this argument "fallback", while dict.get()
        # does not accept that keyword when an optional section is absent.
        raw = section.get(key, None)
        if raw is None:
            return fallback
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            raise ValueError(f"Invalid integer value for '{key}': {raw}")
    scan = cfg['scan'] if 'scan' in cfg else {}
    auth = cfg['auth'] if 'auth' in cfg else {}
    filters = cfg['filters'] if 'filters' in cfg else {}
    output = cfg['output'] if 'output' in cfg else {}
    logging_config = cfg['logging'] if 'logging' in cfg else {}

    # Scan section
    conf['network'] = optional(scan.get('network'))
    conf['file'] = optional(scan.get('file'))
    conf['geo'] = optional(scan.get('geo'))
    conf['geo_list'] = str_to_bool(scan.get('geo_list', False))
    conf['share'] = optional(scan.get('share'))
    conf['list_shares'] = str_to_bool(scan.get('list_shares', False))
    conf['threads'] = safe_getint(scan, 'threads', fallback=None)
    from jesur.core.constants import DEFAULT_PER_HOST_WORKERS
    conf['per_host_workers'] = safe_getint(
        scan, 'per_host_workers', fallback=DEFAULT_PER_HOST_WORKERS
    )
    from jesur.core.constants import RATE_LIMIT_UNLIMITED
    conf['rate_limit'] = safe_getint(scan, 'rate_limit', fallback=RATE_LIMIT_UNLIMITED)
    from jesur.core.constants import TIMEOUT_HOST_DEFAULT
    conf['host_timeout'] = safe_getint(scan, 'host_timeout', fallback=TIMEOUT_HOST_DEFAULT)
    conf['max_hosts'] = safe_getint(scan, 'max_hosts', fallback=0)
    conf['max_duration'] = safe_getint(scan, 'max_duration', fallback=0)
    conf['resume'] = str_to_bool(scan.get('resume', False))
    conf['checkpoint_file'] = optional(scan.get('checkpoint_file'))
    conf['keep_checkpoint'] = str_to_bool(scan.get('keep_checkpoint', False))
    conf['geo_cache_ttl'] = safe_getint(scan, 'geo_cache_ttl', fallback=86400)

    # Auth section
    conf['username'] = optional(auth.get('username', 'guest')) or 'guest'
    conf['password'] = optional(auth.get('password', '')) or ''
    conf['hashes'] = optional(auth.get('hashes', None))
    conf['domain'] = optional(auth.get('domain', 'WORKGROUP')) or 'WORKGROUP'
    conf['password_file'] = optional(auth.get('password_file'))
    conf['prompt_password'] = str_to_bool(auth.get('prompt_password', False))

    # Filters section
    conf['include_ext'] = optional(filters.get('include_ext'))
    conf['exclude_ext'] = optional(filters.get('exclude_ext'))
    conf['min_size'] = safe_getint(filters, 'min_size', fallback=0)
    from jesur.core.constants import MAX_FILE_SIZE_DEFAULT, MAX_READ_BYTES_DEFAULT
    conf['max_size'] = safe_getint(filters, 'max_size', fallback=MAX_FILE_SIZE_DEFAULT)
    conf['max_read_bytes'] = safe_getint(filters, 'max_read_bytes', fallback=MAX_READ_BYTES_DEFAULT)
    conf['filename_pattern'] = optional(filters.get('filename_pattern'))
    conf['exclude_shares'] = optional(filters.get('exclude_shares'))
    conf['include_admin_shares'] = str_to_bool(filters.get('include_admin_shares', False))
    conf['exclude_file'] = optional(filters.get('exclude_file'))
    conf['patterns_file'] = optional(filters.get('patterns_file'))
    conf['scan_archives'] = str_to_bool(filters.get('scan_archives', False))
    conf['archive_max_members'] = safe_getint(filters, 'archive_max_members', fallback=100)
    conf['archive_max_total_bytes'] = safe_getint(filters, 'archive_max_total_bytes', fallback=20 * 1024 * 1024)
    conf['archive_max_member_bytes'] = safe_getint(filters, 'archive_max_member_bytes', fallback=2 * 1024 * 1024)
    conf['archive_max_depth'] = safe_getint(filters, 'archive_max_depth', fallback=1)
    conf['archive_max_ratio'] = safe_getint(filters, 'archive_max_ratio', fallback=100)

    # Output section
    conf['output_json'] = str_to_bool(output.get('output_json', False))
    conf['output_csv'] = str_to_bool(output.get('output_csv', False))
    conf['output_name'] = safe_output_name(output.get('output_name', 'jesur'))
    conf['quiet'] = str_to_bool(output.get('quiet', False))
    conf['verbose'] = str_to_bool(output.get('verbose', False))
    conf['no_stats'] = str_to_bool(output.get('no_stats', False))
    conf['output_dir'] = optional(output.get('output_dir')) or '.'
    conf['download_policy'] = optional(output.get('download_policy')) or 'findings'
    conf['max_total_read_bytes'] = safe_getint(output, 'max_total_read_bytes', fallback=0)
    conf['max_total_download_bytes'] = safe_getint(output, 'max_total_download_bytes', fallback=0)
    conf['encrypt_output'] = str_to_bool(output.get('encrypt_output', False))
    conf['encryption_passphrase_file'] = optional(output.get('encryption_passphrase_file'))
    conf['no_evidence_manifest'] = not str_to_bool(output.get('evidence_manifest', True))

    conf['log_file'] = optional(logging_config.get('file'))
    conf['log_json'] = str_to_bool(logging_config.get('json', False))
    conf['log_max_bytes'] = safe_getint(logging_config, 'max_bytes', fallback=5 * 1024 * 1024)
    conf['log_backup_count'] = safe_getint(logging_config, 'backup_count', fallback=3)

    return conf

def validate_config(config: Dict[str, Any]) -> bool:
    """
    Validate configuration values and raise ValueError for invalid settings.
    
    Args:
        config: Configuration dictionary to validate
        
    Returns:
        True if configuration is valid
        
    Raises:
        ValueError: If configuration contains invalid values
    """
    from jesur.core.constants import MAX_THREADS, MAX_PER_HOST_WORKERS
    
    errors = []
    
    # Validate threads
    if config.get('threads') is not None:
        threads = config['threads']
        if not isinstance(threads, int) or threads < 1 or threads > MAX_THREADS:
            errors.append(f"threads must be an integer between 1 and {MAX_THREADS}, got: {threads}")

    if config.get('per_host_workers') is not None:
        per_host_workers = config['per_host_workers']
        if (
            not isinstance(per_host_workers, int)
            or per_host_workers < 1
            or per_host_workers > MAX_PER_HOST_WORKERS
        ):
            errors.append(
                "per_host_workers must be an integer between 1 and "
                f"{MAX_PER_HOST_WORKERS}, got: {per_host_workers}"
            )
    
    # Validate rate_limit
    if config.get('rate_limit') is not None:
        rate_limit = config['rate_limit']
        if not isinstance(rate_limit, int) or rate_limit < 0:
            errors.append(f"rate_limit must be a non-negative integer, got: {rate_limit}")
    
    # Validate host_timeout
    if config.get('host_timeout') is not None:
        host_timeout = config['host_timeout']
        if not isinstance(host_timeout, int) or host_timeout < 1:
            errors.append(f"host_timeout must be a positive integer (seconds), got: {host_timeout}")

    for key in (
        'max_hosts', 'max_duration', 'geo_cache_ttl', 'max_total_read_bytes',
        'max_total_download_bytes', 'log_backup_count',
    ):
        value = config.get(key)
        if value is not None and (not isinstance(value, int) or value < 0):
            errors.append(f"{key} must be a non-negative integer, got: {value}")

    for key in (
        'archive_max_members', 'archive_max_total_bytes', 'archive_max_member_bytes',
        'archive_max_depth', 'archive_max_ratio', 'log_max_bytes',
    ):
        value = config.get(key)
        if value is not None and (not isinstance(value, int) or value < 1):
            errors.append(f"{key} must be a positive integer, got: {value}")

    if config.get('download_policy') not in (None, 'none', 'findings', 'all'):
        errors.append("download_policy must be one of: none, findings, all")
    
    # Validate file size filters
    if config.get('min_size') is not None:
        min_size = config['min_size']
        if not isinstance(min_size, int) or min_size < 0:
            errors.append(f"min_size must be a non-negative integer (bytes), got: {min_size}")
    
    if config.get('max_size') is not None:
        max_size = config['max_size']
        if not isinstance(max_size, int) or max_size < 1:
            errors.append(f"max_size must be a positive integer (bytes), got: {max_size}")
        else:
            from jesur.core.constants import MAX_FILE_SIZE_LIMIT
            if max_size > MAX_FILE_SIZE_LIMIT:
                errors.append(f"max_size exceeds reasonable limit ({MAX_FILE_SIZE_LIMIT // (1024*1024)}MB), got: {max_size}")
    
    if config.get('max_read_bytes') is not None:
        max_read_bytes = config['max_read_bytes']
        if not isinstance(max_read_bytes, int) or max_read_bytes < 1:
            errors.append(f"max_read_bytes must be a positive integer (bytes), got: {max_read_bytes}")
        else:
            from jesur.core.constants import MAX_READ_BYTES_LIMIT
            if max_read_bytes > MAX_READ_BYTES_LIMIT:
                errors.append(f"max_read_bytes exceeds reasonable limit ({MAX_READ_BYTES_LIMIT // (1024*1024)}MB), got: {max_read_bytes}")
    
    # Validate size relationships
    if config.get('min_size') is not None and config.get('max_size') is not None:
        if config['min_size'] > config['max_size']:
            errors.append(f"min_size ({config['min_size']}) cannot be greater than max_size ({config['max_size']})")
    
    # Validate filename_pattern (regex)
    if config.get('filename_pattern'):
        try:
            re.compile(config['filename_pattern'])
        except re.error as e:
            errors.append(f"Invalid regex pattern in filename_pattern: {e}")
    
    # Validate hashes format if provided
    if config.get('hashes'):
        hashes = config['hashes']
        if ':' in hashes:
            parts = hashes.split(':')
            if len(parts) != 2:
                errors.append("hashes must be in format LMHASH:NTHASH (exactly 2 parts)")
            else:
                lm_hash, nt_hash = parts
                if len(lm_hash) != 32 or len(nt_hash) != 32:
                    errors.append("Each hash must be exactly 32 hexadecimal characters")
                else:
                    try:
                        int(lm_hash, 16)
                        int(nt_hash, 16)
                    except ValueError:
                        errors.append("Hashes must be valid hexadecimal strings")
        else:
            if len(hashes) != 32:
                errors.append("Single hash must be exactly 32 hexadecimal characters")
            else:
                try:
                    int(hashes, 16)
                except ValueError:
                    errors.append("Hash must be a valid hexadecimal string")
    
    if config.get('output_dir') is not None and not isinstance(config['output_dir'], str):
        errors.append(f"output_dir must be a string, got: {type(config['output_dir']).__name__}")
    if config.get('output_name') is not None and not isinstance(config['output_name'], str):
        errors.append(f"output_name must be a string, got: {type(config['output_name']).__name__}")

    if config.get('password_file'):
        pf = config['password_file']
        if not isinstance(pf, str) or not pf.strip():
            errors.append("password_file must be a non-empty path when set")
        elif not os.path.isfile(pf):
            errors.append(f"password_file does not exist or is not a file: {pf}")

    for key in ('patterns_file', 'encryption_passphrase_file'):
        path = config.get(key)
        if path and (not isinstance(path, str) or not os.path.isfile(path)):
            errors.append(f"{key} does not exist or is not a file: {path}")

    if errors:
        error_msg = "Configuration validation errors:\n" + "\n".join(f"  - {e}" for e in errors)
        raise ValueError(error_msg)
    
    return True


def _parse_network_token(line: str) -> Union[ipaddress.IPv4Network, ipaddress.IPv6Network]:
    """Parse a CIDR line; default mask is /32 (IPv4) or /128 (IPv6)."""
    from jesur.core.constants import CIDR_DEFAULT_MASK, CIDR_DEFAULT_MASK_V6
    line = line.strip()
    if '/' not in line:
        line = f"{line}/{CIDR_DEFAULT_MASK_V6 if ':' in line else CIDR_DEFAULT_MASK}"
    net = ipaddress.ip_network(line, strict=False)
    if isinstance(net, ipaddress.IPv6Network):
        from jesur.core.constants import MIN_IPV6_PREFIX_FOR_SCAN, MAX_HOSTS_PER_SCAN
        if net.prefixlen < MIN_IPV6_PREFIX_FOR_SCAN:
            raise ValueError(
                f"IPv6 range /{net.prefixlen} is too broad; use prefix length >= {MIN_IPV6_PREFIX_FOR_SCAN}"
            )
        if net.num_addresses > MAX_HOSTS_PER_SCAN:
            raise ValueError(
                f"IPv6 range has too many addresses to scan; narrow the prefix (max {MAX_HOSTS_PER_SCAN})"
            )
    return net


def _estimate_host_count(net: Union[ipaddress.IPv4Network, ipaddress.IPv6Network]) -> int:
    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen >= 31:
            return int(net.num_addresses)
        return max(0, int(net.num_addresses) - 2)
    # IPv6Network.hosts() excludes the subnet-router anycast address except for
    # /127 and /128 networks. Keep progress totals aligned with actual targets.
    if net.prefixlen >= 127:
        return int(net.num_addresses)
    return max(0, int(net.num_addresses) - 1)


def _collapse_networks(
    networks: Iterable[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]],
) -> List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    """Collapse duplicate/overlapping targets without mixing IP versions."""
    ipv4: List[ipaddress.IPv4Network] = []
    ipv6: List[ipaddress.IPv6Network] = []
    for network in networks:
        if isinstance(network, ipaddress.IPv4Network):
            ipv4.append(network)
        else:
            ipv6.append(network)
    return [*ipaddress.collapse_addresses(ipv4), *ipaddress.collapse_addresses(ipv6)]


def signal_handler(sig, frame):
    """Handle Ctrl+C signal - immediately shutdown and save reports."""
    global _shutdown_count
    _shutdown_count += 1
    
    if _shutdown_count == 1:
        shutdown_flag.set()
        print(f"\n\n{Colors.YELLOW}{Colors.BOLD}[!] Ctrl+C detected. Shutting down gracefully...{Colors.RESET}", flush=True)
        print(f"{Colors.DIM}[*] Press Ctrl+C again to force quit immediately{Colors.RESET}", flush=True)
    else:
        print(f"\n{Colors.RED}{Colors.BOLD}[!!] Force quit!{Colors.RESET}", flush=True)
        os._exit(1)


def _parse_exclude_network_line(line: str) -> Union[ipaddress.IPv4Network, ipaddress.IPv6Network]:
    """Parse exclude file line (allows broad IPv6 exclusions)."""
    from jesur.core.constants import CIDR_DEFAULT_MASK, CIDR_DEFAULT_MASK_V6
    line = line.strip()
    if '/' not in line:
        line = f"{line}/{CIDR_DEFAULT_MASK_V6 if ':' in line else CIDR_DEFAULT_MASK}"
    return ipaddress.ip_network(line, strict=False)


def load_exclude_ips(exclude_file: Optional[str]) -> Set[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    """
    Load excluded IPs/networks from file.
    
    Args:
        exclude_file: Path to file containing IPs/networks to exclude
        
    Returns:
        Set of IPv4Network/IPv6Network objects representing excluded networks
    """
    excluded: Set[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = set()
    if not exclude_file:
        return excluded
    
    try:
        with open(exclude_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    try:
                        excluded.add(_parse_exclude_network_line(line))
                    except ValueError:
                        verbose_print(f"[!] Invalid exclude entry: {line}")
    except (OSError, UnicodeError) as e:
        from jesur.utils.logger import log_error
        log_error(f"IO error loading exclude file {exclude_file}: {e}")
        raise ValueError(f"Cannot read exclude file {exclude_file}: {e}") from e
    
    return excluded

def is_ip_excluded(ip_str: str, excluded_networks: Set[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]) -> bool:
    """
    Check if IP is in any excluded network.
    
    Args:
        ip_str: IP address as string
        excluded_networks: Set of excluded network objects
        
    Returns:
        True if IP is excluded, False otherwise
    """
    if not excluded_networks:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in excluded_networks:
        if ip in net:
            return True
    return False

def print_statistics(stats_dict: Dict[str, Any]) -> None:
    """
    Print scan statistics in a formatted table.
    
    Args:
        stats_dict: Dictionary containing scan statistics
    """
    duration = stats_dict.get('end_time', time.time()) - stats_dict.get('start_time', time.time())
    
    print_section("Scan Statistics")
    print(f"  {Colors.CYAN}Duration:{Colors.RESET} {Colors.WHITE}{format_duration(duration)}{Colors.RESET}")
    print(f"  {Colors.CYAN}Hosts Scanned:{Colors.RESET} {Colors.WHITE}{stats_dict.get('hosts_scanned', 0)}{Colors.RESET}")
    print(f"  {Colors.CYAN}Hosts with SMB:{Colors.RESET} {Colors.WHITE}{stats_dict.get('hosts_with_smb', 0)}{Colors.RESET}")
    print(f"  {Colors.CYAN}Total Shares:{Colors.RESET} {Colors.WHITE}{stats_dict.get('shares_found', 0)}{Colors.RESET}")
    print(f"    {Colors.DIM}├─ Readable:{Colors.RESET} {Colors.WHITE}{stats_dict.get('readable_shares', 0)}{Colors.RESET}")
    print(f"    {Colors.DIM}└─ Writable:{Colors.RESET} {Colors.WHITE}{stats_dict.get('writable_shares', 0)}{Colors.RESET}")
    print(f"  {Colors.CYAN}Files Scanned:{Colors.RESET} {Colors.WHITE}{stats_dict.get('files_scanned', 0)}{Colors.RESET}")
    print(f"  {Colors.CYAN}Data Read:{Colors.RESET} {Colors.WHITE}{format_bytes(stats_dict.get('bytes_read', 0))}{Colors.RESET}")
    incomplete_operations = (
        stats_dict.get('content_read_failures', 0)
        + stats_dict.get('directory_errors', 0)
    )
    if incomplete_operations:
        print(
            f"  {Colors.YELLOW}Incomplete SMB Operations:{Colors.RESET} "
            f"{Colors.WHITE}{incomplete_operations}{Colors.RESET}"
        )
    print(f"  {Colors.CYAN}Sensitive Findings:{Colors.RESET}")
    print(f"    {Colors.DIM}├─ Files:{Colors.RESET} {Colors.RED}{stats_dict.get('sensitive_files_found', 0)}{Colors.RESET}")
    print(f"    {Colors.DIM}├─ Content Matches:{Colors.RESET} {Colors.RED}{stats_dict.get('sensitive_content_found', 0)}{Colors.RESET}")
    print(f"    {Colors.DIM}└─ Downloaded:{Colors.RESET} {Colors.GREEN}{stats_dict.get('files_downloaded', 0)}{Colors.RESET}")
    print()


def _read_secret_file(path: str, label: str) -> str:
    try:
        with open(path, 'r', encoding='utf-8') as secret_file:
            value = secret_file.read().rstrip('\r\n')
    except (OSError, UnicodeError) as e:
        raise ValueError(f"Cannot read {label} file {path}: {e}") from e
    if not value:
        raise ValueError(f"{label.capitalize()} file is empty: {path}")
    return value


def _resolve_encryption_passphrase(args: argparse.Namespace, *, confirm: bool) -> str:
    if getattr(args, 'encryption_passphrase_file', None):
        return _read_secret_file(args.encryption_passphrase_file, 'encryption passphrase')
    environment_value = os.environ.get('JESUR_ENCRYPTION_PASSPHRASE')
    if environment_value:
        return environment_value
    if not sys.stdin.isatty():
        raise ValueError(
            'Encryption requires --encryption-passphrase-file, '
            'JESUR_ENCRYPTION_PASSPHRASE, or an interactive terminal'
        )
    first = getpass.getpass('Encryption passphrase: ')
    if not first:
        raise ValueError('Encryption passphrase must not be empty')
    if confirm and first != getpass.getpass('Confirm encryption passphrase: '):
        raise ValueError('Encryption passphrases do not match')
    return first


def _confirm_all_downloads(args: argparse.Namespace) -> None:
    if args.download_policy != 'all' or args.yes:
        return
    if not sys.stdin.isatty():
        raise ValueError('--download-policy all requires --yes in non-interactive mode')
    answer = input('Download every eligible remote file? Type "yes" to continue: ')
    if answer.strip().lower() != 'yes':
        raise ValueError('Full-share download was not confirmed')

def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    context.reset_runtime_state()
    # File/share cache entries describe a specific remote scan and must not leak
    # into a second in-process invocation with different credentials or targets.
    from jesur.utils.cache import cache_manager
    cache_manager.clear_cache()
    global _shutdown_count
    _shutdown_count = 0

    initial_parser = argparse.ArgumentParser(add_help=False)
    initial_parser.add_argument('--config', help='Config file path', default=DEFAULT_CONFIG_PATH)
    initial_args, remaining_argv = initial_parser.parse_known_args()
    try:
        config_values = load_config(initial_args.config)
        validate_config(config_values)
    except (configparser.Error, OSError, ValueError) as e:
        print(f"{Colors.RED}[!] Configuration Error:{Colors.RESET}")
        print(str(e))
        sys.exit(1)

    parser = argparse.ArgumentParser(
        parents=[initial_parser],
        description='JESUR - SMB Share Scanner - Enhanced Penetration Testing Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.0/24                    # Scan a network
  %(prog)s -f targets.txt --threads 30       # Scan from file
  %(prog)s --geo tr_TR --quiet               # Scan Turkey IPs (quiet mode)
  %(prog)s 10.0.0.0/8 --exclude-ext exe,dll  # Exclude binary files
  %(prog)s 192.168.1.0/24 --min-size 1024    # Files >= 1KB only
        """
    )

    # Target specification
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument('network', help='Network to scan (IPv4/IPv6 CIDR, e.g. 192.168.1.0/24 or 2001:db8::/120)', nargs='?')
    group.add_argument('-f', '--file', help='File containing networks in CIDR format')
    group.add_argument('--geo', help='Country code to scan (e.g., tr_TR, us_US)')
    group.add_argument('--geo-list', help='List all available country codes', action='store_true')
    group.add_argument('--geo-cache-clear', help='Clear the persistent Geo-IP cache and exit', action='store_true')
    group.add_argument('--validate-patterns', metavar='FILE', help='Validate a custom pattern file and exit')
    group.add_argument('--decrypt-file', metavar='FILE', help='Decrypt a .jesurenc file and exit')
    
    # Authentication
    auth_group = parser.add_argument_group('Authentication Options')
    auth_group.add_argument('-u', '--username', help='Domain username', default='guest')
    auth_group.add_argument('-p', '--password', help='User password (if empty, uses JESUR_PASSWORD env)', default='')
    auth_group.add_argument('--password-file', help='Read password from file (UTF-8); overrides -p and env', default=None)
    auth_group.add_argument('--hashes', help='NTLM hashes (LMHASH:NTHASH)', default=None)
    auth_group.add_argument('-d', '--domain', help='Domain name', default='WORKGROUP')
    auth_group.add_argument('--prompt-password', help='Prompt for the SMB password without echo', action='store_true')
    
    # Scan options
    scan_group = parser.add_argument_group('Scan Options')
    scan_group.add_argument('--share', help='Scan only specified share')
    scan_group.add_argument('--list-shares', help='Only list shares, do not scan contents', action='store_true')
    scan_group.add_argument('--threads', help='Number of parallel connections (default: auto)', type=int)
    from jesur.core.constants import DEFAULT_PER_HOST_WORKERS
    scan_group.add_argument(
        '--per-host-workers',
        type=int,
        default=DEFAULT_PER_HOST_WORKERS,
        help='Independent SMB sessions per host for concurrent subtree scanning (default: 4)',
    )
    scan_group.add_argument('--rate-limit', help='Max IPs to scan per second (0=unlimited)', type=int, default=0)
    scan_group.add_argument('--max-hosts', help='Maximum hosts to submit in this run (0=unlimited)', type=int, default=0)
    scan_group.add_argument('--max-duration', help='Maximum total scan duration in seconds (0=unlimited)', type=int, default=0)
    scan_group.add_argument('--resume', help='Resume from a compatible checkpoint', action='store_true')
    scan_group.add_argument('--checkpoint-file', help='SQLite checkpoint path')
    scan_group.add_argument('--keep-checkpoint', help='Keep checkpoint after a complete scan', action='store_true')
    scan_group.add_argument('--geo-cache-ttl', help='Geo-IP cache lifetime in seconds (0=always refresh)', type=int, default=86400)
    
    # Filtering options
    filter_group = parser.add_argument_group('Filtering Options')
    filter_group.add_argument('--include-ext', help='Only scan files with these extensions (comma-separated)', type=str)
    filter_group.add_argument('--exclude-ext', help='Skip files with these extensions (comma-separated)', type=str)
    filter_group.add_argument('--min-size', help='Minimum file size in bytes', type=int, default=0)
    from jesur.core.constants import MAX_FILE_SIZE_DEFAULT, MAX_READ_BYTES_DEFAULT
    filter_group.add_argument('--max-size', help='Maximum file size in bytes', type=int, default=MAX_FILE_SIZE_DEFAULT)
    filter_group.add_argument('--max-read-bytes', help='Maximum bytes to read from a file (content scan)', type=int, default=MAX_READ_BYTES_DEFAULT)
    filter_group.add_argument('--filename-pattern', help='Regex pattern for filename matching', type=str)
    filter_group.add_argument('--exclude-shares', help='Shares to exclude (comma-separated, e.g., IPC$,ADMIN$)', type=str)
    filter_group.add_argument('--include-admin-shares', help='Include administrative shares (C$, ADMIN$, etc.)', action='store_true')
    filter_group.add_argument('--exclude-file', help='File containing IPs/networks to exclude')
    filter_group.add_argument('--patterns-file', help='Validated custom detection pattern JSON file')
    filter_group.add_argument('--scan-archives', help='Analyze bounded ZIP/TAR members', action='store_true')
    filter_group.add_argument('--archive-max-members', type=int, default=100, help='Maximum members analyzed per archive')
    filter_group.add_argument('--archive-max-total-bytes', type=int, default=20 * 1024 * 1024, help='Maximum expanded bytes analyzed per archive')
    filter_group.add_argument('--archive-max-member-bytes', type=int, default=2 * 1024 * 1024, help='Maximum bytes analyzed per archive member')
    filter_group.add_argument('--archive-max-depth', type=int, default=1, help='Maximum nested archive depth')
    filter_group.add_argument('--archive-max-ratio', type=int, default=100, help='Maximum ZIP expansion ratio')
    
    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument('--output-json', help='Export results to JSON', action='store_true')
    output_group.add_argument('--output-csv', help='Export results to CSV', action='store_true')
    output_group.add_argument('--output-name', help='Base name for output files', default='jesur')
    output_group.add_argument('--quiet', '-q', help='Quiet mode - minimal output', action='store_true')
    output_group.add_argument('--verbose', '-v', help='Verbose mode - detailed output', action='store_true')
    output_group.add_argument('--no-stats', help='Do not print statistics', action='store_true')
    output_group.add_argument('--output-dir', help='Base directory for out_download/ and reports/', default='.')
    output_group.add_argument('--download-policy', choices=('none', 'findings', 'all'), default='findings', help='Evidence download policy')
    output_group.add_argument('--no-download', action='store_true', help='Alias for --download-policy none')
    output_group.add_argument('--yes', action='store_true', help='Confirm high-impact non-interactive operations')
    output_group.add_argument('--max-total-read-bytes', type=int, default=0, help='Global content-read budget (0=unlimited)')
    output_group.add_argument('--max-total-download-bytes', type=int, default=0, help='Global evidence-download budget (0=unlimited)')
    output_group.add_argument('--no-evidence-manifest', action='store_true', help='Do not create the SHA-256 evidence manifest')
    output_group.add_argument('--encrypt-output', action='store_true', help='Replace reports and evidence with AES-GCM encrypted files')
    output_group.add_argument('--encryption-passphrase-file', help='Read the output encryption passphrase from a UTF-8 file')
    output_group.add_argument('--decrypt-destination', help='Destination for --decrypt-file')

    logging_group = parser.add_argument_group('Logging Options')
    logging_group.add_argument('--log-file', help='Write rotating logs to this file')
    logging_group.add_argument('--log-json', action='store_true', help='Use structured JSON log records')
    logging_group.add_argument('--log-max-bytes', type=int, default=5 * 1024 * 1024, help='Rotate the log after this many bytes')
    logging_group.add_argument('--log-backup-count', type=int, default=3, help='Number of rotated logs to retain')
    parser.add_argument('--host-timeout', help='Per-host timeout (seconds)', type=int)

    parser.set_defaults(**config_values)
    args = parser.parse_args(remaining_argv)
    args.output_name = safe_output_name(args.output_name)
    if args.no_download:
        args.download_policy = 'none'

    # Config values are validated before parser construction, but CLI values can
    # override them. Validate the effective configuration as well.
    try:
        validate_config(vars(args))
    except ValueError as e:
        parser.error(str(e))

    # Fill positional network from config if missing
    special_operation = any(
        [args.geo_list, args.geo_cache_clear, args.validate_patterns, args.decrypt_file]
    )
    if not any([args.network, args.file, args.geo, special_operation]):
        if config_values.get('network'):
            args.network = config_values.get('network')
        elif config_values.get('file'):
            args.file = config_values.get('file')
        elif config_values.get('geo'):
            args.geo = config_values.get('geo')

    if not any([args.network, args.file, args.geo, special_operation]):
        parser.error('A scan target or standalone maintenance operation must be provided.')

    # Set global verbosity
    context.verbose_mode = args.verbose
    context.quiet_mode = args.quiet

    if args.validate_patterns:
        from jesur.core.analyzer import read_pattern_config
        try:
            normalized_patterns = read_pattern_config(args.validate_patterns)
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as e:
            parser.error(f"Invalid pattern file: {e}")
        print(
            f"Pattern file is valid (schema {normalized_patterns['schema_version']}, "
            f"{len(normalized_patterns['patterns'])} custom patterns)."
        )
        return

    if args.geo_cache_clear:
        from jesur.utils.cache import cache_manager
        removed = cache_manager.clear_geo_ip_cache()
        print('Geo-IP cache cleared.' if removed else 'Geo-IP cache was already empty.')
        return

    if args.decrypt_file:
        from jesur.utils.encryption import decrypt_file
        try:
            passphrase = _resolve_encryption_passphrase(args, confirm=False)
            destination = args.decrypt_destination
            if not destination:
                destination = (
                    args.decrypt_file[:-9]
                    if args.decrypt_file.endswith('.jesurenc')
                    else f"{args.decrypt_file}.decrypted"
                )
            if os.path.exists(destination) and not args.yes:
                raise ValueError('Decrypt destination exists; use --yes to replace it')
            decrypted = decrypt_file(args.decrypt_file, destination, passphrase)
        except (OSError, ValueError) as e:
            parser.error(str(e))
        print(f"Decrypted file: {decrypted}")
        return

    if args.geo_list:
        list_country_codes()
        return

    if getattr(args, 'password_file', None):
        try:
            args.password = _read_secret_file(args.password_file, 'password')
        except ValueError as e:
            print(f"{Colors.RED}[!] {e}{Colors.RESET}")
            sys.exit(1)
    elif args.prompt_password and not args.hashes:
        if not sys.stdin.isatty():
            parser.error('--prompt-password requires an interactive terminal')
        args.password = getpass.getpass('SMB password: ')
    elif not args.password and os.environ.get('JESUR_PASSWORD'):
        args.password = os.environ['JESUR_PASSWORD']

    out_base = os.path.abspath(os.path.expanduser(getattr(args, 'output_dir', None) or '.'))
    context.output_dir = out_base
    try:
        os.makedirs(os.path.join(out_base, 'out_download'), exist_ok=True)
        os.makedirs(os.path.join(out_base, 'reports'), exist_ok=True)
    except OSError as e:
        print(f"{Colors.RED}[!] Cannot create output directories under {out_base}: {e}{Colors.RESET}")
        sys.exit(1)

    scan_id = uuid.uuid4().hex
    context.scan_id = scan_id
    context.log_json = args.log_json
    from jesur.utils.logger import configure_logging, log_info
    try:
        configure_logging(
            scan_id=scan_id,
            log_file=args.log_file,
            json_format=args.log_json,
            max_bytes=args.log_max_bytes,
            backup_count=args.log_backup_count,
        )
        _confirm_all_downloads(args)
    except (OSError, ValueError) as e:
        parser.error(str(e))
    log_info(f"Scan initialized with ID {scan_id}")

    encryption_passphrase = None
    if args.encrypt_output:
        try:
            encryption_passphrase = _resolve_encryption_passphrase(args, confirm=True)
        except ValueError as e:
            parser.error(str(e))

    if args.patterns_file:
        from jesur.core.analyzer import configure_pattern_file
        try:
            configure_pattern_file(args.patterns_file)
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as e:
            parser.error(f"Invalid pattern file: {e}")
        context.pattern_file = os.path.abspath(args.patterns_file)

    # Parse filters
    def normalize_extensions(ext_str):
        """Normalize extension string: remove dots, spaces, and empty values."""
        if not ext_str:
            return None
        extensions = []
        for ext in ext_str.lower().split(','):
            ext = ext.strip().lstrip('.')
            if ext:
                extensions.append(ext)
        return set(extensions) if extensions else None
    
    compiled_filename_pattern = None
    if args.filename_pattern:
        try:
            compiled_filename_pattern = re.compile(args.filename_pattern)
        except re.error as e:
            print(f"{Colors.RED}[!] Invalid filename_pattern regex: {e}{Colors.RESET}")
            sys.exit(1)

    scan_filters = {
        'include_ext': normalize_extensions(args.include_ext),
        'exclude_ext': normalize_extensions(args.exclude_ext),
        'min_size': args.min_size,
        'max_size': args.max_size,
        'max_read_bytes': args.max_read_bytes,
        'filename_pattern': compiled_filename_pattern,
        'exclude_shares': set(s.upper().strip() for s in args.exclude_shares.split(',') if s.strip()) if args.exclude_shares else set(),
        'include_admin_shares': args.include_admin_shares,
        'download_policy': args.download_policy,
        'scan_archives': args.scan_archives,
        'archive_max_members': args.archive_max_members,
        'archive_max_total_bytes': args.archive_max_total_bytes,
        'archive_max_member_bytes': args.archive_max_member_bytes,
        'archive_max_depth': args.archive_max_depth,
        'archive_max_ratio': args.archive_max_ratio,
    }
    
    # Debug: Show parsed filters
    if args.verbose:
        verbose_print(f"[DEBUG] Exclude extensions: {scan_filters['exclude_ext']}")
        verbose_print(f"[DEBUG] Include extensions: {scan_filters['include_ext']}")
        ie = scan_filters.get('include_ext')
        if ie is not None and 'txt' not in ie:
            verbose_print(
                f"{Colors.YELLOW}[*] include-ext is set without 'txt' — .txt files will not be scanned.{Colors.RESET}"
            )
        xe = scan_filters.get('exclude_ext')
        if xe and 'txt' in xe:
            verbose_print(
                f"{Colors.YELLOW}[*] exclude-ext includes 'txt' — plain-text files are skipped.{Colors.RESET}"
            )
        elif ie is None and (xe is None or 'txt' not in xe):
            verbose_print(f"{Colors.DIM}[*] Plain-text files (.txt, .cfg, …) are included in content scan.{Colors.RESET}")

    # Add default admin shares to exclude if not explicitly included
    if not scan_filters['include_admin_shares']:
        scan_filters['exclude_shares'].update(DEFAULT_ADMIN_SHARES)
    
    # Store filters in context for scanner to access
    context.scan_filters = scan_filters

    # Parse Hashes
    lm_hash = nt_hash = None
    if args.hashes:
        try:
            if ':' in args.hashes:
                lm_hash, nt_hash = args.hashes.split(':')
            else:
                nt_hash = args.hashes
                lm_hash = "00000000000000000000000000000000"
        except (ValueError, AttributeError):
            from jesur.utils.errors import ErrorMessages
            print(f"{Colors.RED}[!] Error: Invalid hash format.{Colors.RESET}")
            print(ErrorMessages.format(ErrorMessages.CONFIG_INVALID_HASH_FORMAT))
            sys.exit(1)
        except Exception as e:
            from jesur.utils.logger import log_error
            log_error(f"Unexpected error parsing hashes: {e}", exc_info=True)
            print(f"{Colors.RED}[!] Error: Invalid hash format.{Colors.RESET}")
            sys.exit(1)

    # Load excluded IPs
    try:
        excluded_networks = load_exclude_ips(args.exclude_file)
    except ValueError as e:
        print(f"{Colors.RED}[-] {e}{Colors.RESET}")
        sys.exit(1)
    if excluded_networks:
        verbose_print(f"[*] Loaded {len(excluded_networks)} excluded networks")

    # Prepare networks
    networks = []
    total_hosts = 0
    
    if args.geo:
        # Accept both ISO country codes ("TR") and locale-like values
        # documented by JESUR ("tr_TR", "uk_GB").
        country_code = args.geo.rsplit('_', 1)[-1].upper()
        networks = get_country_ip_ranges(
            country_code,
            cache_ttl_seconds=args.geo_cache_ttl,
        )
        if not networks:
            print(f"[-] No IP ranges found for {country_code}")
            sys.exit(1)
        total_hosts = sum(_estimate_host_count(net) for net in networks)
    elif args.file:
        try:
            with open(args.file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        try:
                            net = _parse_network_token(line)
                            networks.append(net)
                            total_hosts += _estimate_host_count(net)
                        except ValueError as e:
                            print(f"[-] Invalid network: {line} ({e})")
        except (OSError, UnicodeError) as e:
            print(f"[-] Cannot read target file {args.file}: {e}")
            sys.exit(1)
        if not networks:
            print(f"{Colors.RED}[-] No valid networks in file: {args.file}{Colors.RESET}")
            sys.exit(1)
    else:
        try:
            net = _parse_network_token(args.network)
            networks.append(net)
            total_hosts = _estimate_host_count(net)
        except ValueError as e:
            print(f"[-] Invalid network format: {args.network} ({e})")
            sys.exit(1)

    # A target file can contain duplicate or overlapping networks. Collapsing
    # them avoids duplicate SMB sessions, downloads, and inflated statistics.
    networks = _collapse_networks(networks)
    total_hosts = sum(_estimate_host_count(net) for net in networks)

    from jesur.core.budget import ScanBudget
    budget_deadline = (
        time.monotonic() + args.max_duration if args.max_duration > 0 else None
    )
    budget_manager = None
    if args.max_total_read_bytes > 0 or args.max_total_download_bytes > 0:
        budget_manager = multiprocessing.get_context('spawn').Manager()
        budget_state = budget_manager.dict(bytes_read=0, bytes_downloaded=0)
        budget_lock = budget_manager.RLock()
    else:
        budget_state = None
        budget_lock = None
    scan_budget = ScanBudget(
        max_read_bytes=args.max_total_read_bytes,
        max_download_bytes=args.max_total_download_bytes,
        deadline=budget_deadline,
        state=budget_state,
        lock=budget_lock,
    )
    context.scan_budget = scan_budget

    checkpoint_store = None
    checkpoint_hosts: Set[str] = set()
    checkpoint_path = args.checkpoint_file
    if (args.resume or args.keep_checkpoint) and not checkpoint_path:
        checkpoint_path = os.path.join(out_base, '.jesur-checkpoint.sqlite3')
    if checkpoint_path:
        from jesur.utils.checkpoint import CheckpointStore, checkpoint_fingerprint
        auth_material = ':'.join(
            [args.username, args.domain, args.password or '', lm_hash or '', nt_hash or '']
        )
        fingerprint = checkpoint_fingerprint(
            {
                'networks': [str(network) for network in networks],
                'share': args.share,
                'list_shares': args.list_shares,
                'filters': {
                    key: (
                        sorted(value)
                        if isinstance(value, set)
                        else value.pattern
                        if isinstance(value, re.Pattern)
                        else value
                    )
                    for key, value in scan_filters.items()
                },
                'auth': hashlib.sha256(auth_material.encode('utf-8')).hexdigest(),
            }
        )
        try:
            checkpoint_store = CheckpointStore(
                checkpoint_path,
                fingerprint,
                resume=args.resume,
            )
            checkpoint_hosts = checkpoint_store.completed_hosts()
        except (OSError, ValueError, sqlite3.Error) as e:
            parser.error(f"Cannot initialize checkpoint: {e}")

    # Threading calc
    from jesur.core.constants import (
        MAX_THREADS, DEFAULT_THREADS_SMALL_NETWORK,
        DEFAULT_THREADS_MEDIUM_NETWORK, SMALL_NETWORK_THRESHOLD,
        MEDIUM_NETWORK_THRESHOLD
    )
    if args.threads:
        max_workers = min(args.threads, MAX_THREADS)
    else:
        if total_hosts <= SMALL_NETWORK_THRESHOLD:
            max_workers = DEFAULT_THREADS_SMALL_NETWORK
        elif total_hosts <= MEDIUM_NETWORK_THRESHOLD:
            max_workers = total_hosts
        else:
            max_workers = min(DEFAULT_THREADS_MEDIUM_NETWORK, total_hosts // 2)

    print_header("JESUR - SMB Share Scanner")
    
    if not args.quiet:
        print_section("Scan Configuration")
        print(f"  {Colors.CYAN}Target Hosts:{Colors.RESET} {Colors.WHITE}{total_hosts}{Colors.RESET}")
        print(f"  {Colors.CYAN}Threads:{Colors.RESET} {Colors.WHITE}{max_workers}{Colors.RESET}")
        print(
            f"  {Colors.CYAN}Per-host Workers:{Colors.RESET} "
            f"{Colors.WHITE}{args.per_host_workers}{Colors.RESET}"
        )
        print(f"  {Colors.CYAN}Auth:{Colors.RESET} {Colors.WHITE}{args.username}@{args.domain}{Colors.RESET}")
        if args.rate_limit:
            print(f"  {Colors.CYAN}Rate Limit:{Colors.RESET} {Colors.WHITE}{args.rate_limit} IPs/sec{Colors.RESET}")
        if scan_filters['include_ext']:
            print(f"  {Colors.CYAN}Include Extensions:{Colors.RESET} {Colors.WHITE}{', '.join(scan_filters['include_ext'])}{Colors.RESET}")
        if scan_filters['exclude_ext']:
            print(f"  {Colors.CYAN}Exclude Extensions:{Colors.RESET} {Colors.WHITE}{', '.join(scan_filters['exclude_ext'])}{Colors.RESET}")
        if scan_filters['filename_pattern']:
            print(f"  {Colors.CYAN}Filename Pattern:{Colors.RESET} {Colors.WHITE}{args.filename_pattern}{Colors.RESET}")
        print()

    # Execution
    completed_hosts = 0
    resumed_hosts = 0
    security_assessments: List[Dict[str, Any]] = []
    start_time = time.time()
    scan_stats.start_time = start_time
    from jesur.core.constants import TIMEOUT_HOST_DEFAULT
    host_timeout = args.host_timeout if args.host_timeout else TIMEOUT_HOST_DEFAULT
    
    # Rate limiting
    last_submit_time = time.time()
    rate_limit_delay = 1.0 / args.rate_limit if args.rate_limit > 0 else 0
    skipped_hosts = 0
    submitted_hosts = 0
    failed_hosts = 0
    scan_fully_completed = False
    budget_stopped = False
    
    # Import scanner
    from jesur.core.process_scanner import scan_host_with_timeout
    
    quiet_print(f"\n{Colors.CYAN}Progress:{Colors.RESET} Starting scan...")
    
    # Progress monitor
    import threading
    completed_lock = threading.Lock()
    monitor_stop = threading.Event()
    def get_completed():
        with completed_lock:
            return completed_hosts + skipped_hosts + resumed_hosts
    
    from jesur.core.constants import PROGRESS_UPDATE_INTERVAL, PROGRESS_MONITOR_SLEEP
    def progress_monitor():
        last_monitor_update = 0.0
        while not monitor_stop.is_set() and not shutdown_flag.is_set():
            current_time = time.time()
            if (current_time - last_monitor_update) >= PROGRESS_UPDATE_INTERVAL:
                last_monitor_update = current_time
                status = scan_status.get_status()
                elapsed = current_time - start_time
                done = get_completed()
                progress = (done / total_hosts) * 100 if total_hosts > 0 else 0
                progress = min(progress, 100.0)
                
                if done > 0:
                    rate = done / elapsed
                    remaining = max(total_hosts - done, 0)
                    eta = remaining / rate if rate > 0 else 0
                    eta_str = f"ETA: {format_duration(eta)}"
                else:
                    eta_str = "ETA: calculating..."
                
                action_parts = []
                if status.get('share'):
                    action_parts.append(status['share'])
                if status.get('path'):
                    action_parts.append(status['path'])
                if status.get('action'):
                    action_parts.append(status['action'])
                action_str = " / ".join([str(x) for x in action_parts if x])
                
                msg = f"\r{Colors.CYAN}Progress:{Colors.RESET} [{done}/{total_hosts}] {progress:.1f}% | {Colors.DIM}{status['ip']} {action_str}{Colors.RESET} | {Colors.DIM}{eta_str}{Colors.RESET}      "
                sys.stdout.write(msg[:120])
                sys.stdout.flush()
            time.sleep(PROGRESS_MONITOR_SLEEP)
    
    monitor_thread = threading.Thread(target=progress_monitor, daemon=True)
    if not args.quiet:
        monitor_thread.start()

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {}

            def iter_target_ips():
                nonlocal resumed_hosts
                for net in networks:
                    for ip in net.hosts():
                        if shutdown_flag.is_set():
                            return
                        ip_text = str(ip)
                        if ip_text in checkpoint_hosts:
                            with completed_lock:
                                resumed_hosts += 1
                            continue
                        yield ip_text

            def submit_scan(ip: str):
                nonlocal last_submit_time, submitted_hosts
                if rate_limit_delay > 0:
                    current_time = time.time()
                    elapsed = current_time - last_submit_time
                    if elapsed < rate_limit_delay:
                        time.sleep(rate_limit_delay - elapsed)
                    last_submit_time = time.time()

                scan_status.update(ip=ip, action="Scanning...")
                effective_timeout = host_timeout
                if budget_deadline is not None:
                    effective_timeout = max(
                        1,
                        min(
                            host_timeout,
                            math.ceil(max(0.0, budget_deadline - time.monotonic())),
                        ),
                    )
                future = executor.submit(
                    scan_host_with_timeout,
                    ip=ip,
                    timeout=effective_timeout,
                    target_share=args.share,
                    list_shares_only=args.list_shares,
                    username=args.username,
                    password=args.password,
                    domain=args.domain,
                    lm_hash=lm_hash,
                    nt_hash=nt_hash,
                    per_host_workers=args.per_host_workers,
                )
                future_to_ip[future] = ip
                submitted_hosts += 1

            def collect_future(future):
                nonlocal completed_hosts, failed_hosts
                ip = future_to_ip.pop(future)
                try:
                    scan_result = future.result()
                except (ConnectionError, TimeoutError, OSError) as e:
                    failed_hosts += 1
                    from jesur.utils.logger import log_debug
                    log_debug(f"Network error scanning {ip}: {e}")
                    verbose_print(f"[-] Error scanning {ip}: {e}")
                except Exception as e:
                    failed_hosts += 1
                    from jesur.utils.logger import log_error
                    log_error(f"Unexpected error scanning {ip}: {e}", exc_info=True)
                    verbose_print(f"[-] Error scanning {ip}: {e}")
                else:
                    if scan_result['success']:
                        if scan_result.get('security'):
                            security_assessments.append(scan_result['security'])
                        if scan_result['results']:
                            with context.results_lock:
                                results.extend(scan_result['results'])
                        if scan_result['files']:
                            with context.all_files_lock:
                                all_files.extend(scan_result['files'])

                        if scan_result['stats']:
                            stats = scan_result['stats']
                            scan_stats.increment(
                                hosts_with_smb=stats.get('hosts_with_smb', 0),
                                shares_found=stats.get('shares_found', 0),
                                readable_shares=stats.get('readable_shares', 0),
                                writable_shares=stats.get('writable_shares', 0),
                                files_scanned=stats.get('files_scanned', 0),
                                sensitive_files_found=stats.get('sensitive_files_found', 0),
                                sensitive_content_found=stats.get('sensitive_content_found', 0),
                                bytes_read=stats.get('bytes_read', 0),
                                files_downloaded=stats.get('files_downloaded', 0),
                                content_read_failures=stats.get('content_read_failures', 0),
                                directory_errors=stats.get('directory_errors', 0),
                            )
                        if scan_result.get('timed_out') or scan_result.get('partial'):
                            if scan_result.get('timed_out'):
                                reason = (
                                    "host timeout reached; increase --host-timeout "
                                    "for a complete scan"
                                )
                            else:
                                reason = (
                                    scan_result.get('error')
                                    or "SMB operations remained incomplete"
                                )
                            quiet_print(
                                f"\n{Colors.YELLOW}[!] {ip}: {reason}; "
                                f"preserving {len(scan_result.get('results') or [])} finding(s) "
                                f"and {len(scan_result.get('files') or [])} file(s).{Colors.RESET}"
                            )
                            # Treat truncated hosts as incomplete so resume can continue them.
                            failed_hosts += 1
                        elif checkpoint_store is not None:
                            checkpoint_store.mark_completed([ip])
                    elif scan_result.get('error'):
                        failed_hosts += 1
                        # Errors remain visible in quiet mode and are retained by
                        # the optional structured log in the parent process.
                        from jesur.utils.logger import log_error
                        log_error(f"{ip}: {scan_result['error']}")
                finally:
                    with completed_lock:
                        completed_hosts += 1
                    scan_stats.increment(hosts_scanned=1)

            host_iter = iter_target_ips()
            exhausted = False
            max_pending = max(1, max_workers * 2)

            while (future_to_ip or not exhausted) and not shutdown_flag.is_set():
                while not exhausted and len(future_to_ip) < max_pending and not shutdown_flag.is_set():
                    if scan_budget.time_exhausted():
                        exhausted = True
                        budget_stopped = True
                        break
                    if args.max_hosts > 0 and submitted_hosts >= args.max_hosts:
                        exhausted = True
                        budget_stopped = True
                        break
                    try:
                        ip = next(host_iter)
                    except StopIteration:
                        exhausted = True
                        break

                    if is_ip_excluded(ip, excluded_networks):
                        verbose_print(f"[*] Skipping excluded IP: {ip}")
                        with completed_lock:
                            skipped_hosts += 1
                        continue

                    submit_scan(ip)

                if not future_to_ip:
                    if exhausted:
                        break
                    continue

                done, _ = wait(
                    list(future_to_ip.keys()),
                    timeout=0.5,
                    return_when=FIRST_COMPLETED,
                )

                for future in done:
                    collect_future(future)

            scan_fully_completed = (
                exhausted
                and not budget_stopped
                and not shutdown_flag.is_set()
                and not future_to_ip
                and failed_hosts == 0
            )

            if submitted_hosts == 0 and not shutdown_flag.is_set():
                if resumed_hosts:
                    quiet_print(f"\n{Colors.GREEN}[*] All target hosts were already completed in the checkpoint.{Colors.RESET}")
                elif skipped_hosts:
                    quiet_print(f"\n{Colors.YELLOW}[*] All generated target hosts were excluded.{Colors.RESET}")
                else:
                    quiet_print(f"\n{Colors.YELLOW}[*] No target hosts were generated from the requested networks.{Colors.RESET}")
            
            if shutdown_flag.is_set():
                for pending_future in future_to_ip:
                    pending_future.cancel()
                executor.shutdown(wait=False, cancel_futures=True)
                if not args.quiet:
                    print(f"\n{Colors.YELLOW}[!] Shutdown requested, stopping...{Colors.RESET}")

    except KeyboardInterrupt:
        shutdown_flag.set()
        if not args.quiet:
            print(f"\n{Colors.RED}[!] KeyboardInterrupt - stopping scan...{Colors.RESET}")
    except Exception as e:
        from jesur.utils.logger import log_error
        log_error(f"Unexpected error during scan execution: {e}", exc_info=True)
        print(f"\n{Colors.RED}[-] Error: {e}{Colors.RESET}")
        if args.verbose:
            traceback.print_exc()
    finally:
        monitor_stop.set()
        if monitor_thread.is_alive():
            monitor_thread.join(timeout=PROGRESS_MONITOR_SLEEP * 2 + 0.1)

    if checkpoint_store is not None:
        try:
            if scan_fully_completed and not args.keep_checkpoint:
                checkpoint_store.remove()
            else:
                checkpoint_store.close()
        except (OSError, sqlite3.Error) as e:
            from jesur.utils.logger import log_error
            log_error(f"Cannot finalize checkpoint: {e}")


    # Force flag end time and report
    scan_stats.end_time = time.time()
    stats_snapshot = scan_stats.get_stats()
    stats_snapshot['scan_id'] = scan_id
    stats_snapshot['resumed_hosts'] = resumed_hosts
    stats_snapshot['smb_security'] = security_assessments
    budget_usage = scan_budget.snapshot()
    stats_snapshot['budgets'] = {
        'max_hosts': args.max_hosts,
        'max_duration': args.max_duration,
        'max_total_read_bytes': args.max_total_read_bytes,
        'max_total_download_bytes': args.max_total_download_bytes,
        'bytes_read_reserved': budget_usage['bytes_read'],
        'bytes_downloaded_reserved': budget_usage['bytes_downloaded'],
        'stopped_by_budget': budget_stopped,
        'failed_hosts': failed_hosts,
    }
    
    if not args.quiet:
        print(f"\n\n{Colors.GREEN}[*] Scan completed/interrupted.{Colors.RESET}", flush=True)
    
    # Print statistics
    if not args.no_stats and not args.quiet:
        try:
            print_statistics(stats_snapshot)
        except Exception as e:
            from jesur.utils.logger import log_error
            log_error(f"Error printing statistics: {e}", exc_info=True)
            if args.verbose:
                print(f"{Colors.YELLOW}[!] Error printing stats: {e}{Colors.RESET}")
    
    # Save reports with timeout protection
    reports_dir = os.path.join(out_base, 'reports')
    generated_report_files: List[str] = []
    try:
        if not args.list_shares and (results or all_files):
            quiet_print("[*] Saving reports...")
            download_href_prefix = '../out_download/'
            report_html, _ = save_results(
                all_files, results, args.output_name, args, stats_snapshot,
                reports_dir=reports_dir, download_href_prefix=download_href_prefix,
            )
            if report_html:
                generated_report_files.append(report_html)
                quiet_print(f"{Colors.GREEN}[+] HTML report:{Colors.RESET} {report_html}")
            
            # Export to JSON
            if args.output_json:
                filenames = get_export_filenames(args.output_name, 'json')
                if all_files:
                    json_path = os.path.join(reports_dir, filenames['files'])
                    json_file = export_to_json(all_files, stats_snapshot, json_path)
                    if json_file:
                        generated_report_files.append(json_file)
                        quiet_print(f"{Colors.GREEN}[+] JSON (files):{Colors.RESET} {json_file}")
                if results:
                    json_path_s = os.path.join(reports_dir, filenames['sensitive'])
                    json_sensitive = export_to_json(results, stats_snapshot, json_path_s)
                    if json_sensitive:
                        generated_report_files.append(json_sensitive)
                        quiet_print(f"{Colors.GREEN}[+] JSON (sensitive):{Colors.RESET} {json_sensitive}")
                
                stats_path = os.path.join(reports_dir, filenames['stats'])
                stats_file = export_statistics(stats_snapshot, stats_path)
                if stats_file:
                    generated_report_files.append(stats_file)
                    quiet_print(f"{Colors.GREEN}[+] Statistics:{Colors.RESET} {stats_file}")
            
            # Export to CSV
            if args.output_csv:
                filenames = get_export_filenames(args.output_name, 'csv')
                if all_files:
                    csv_path = os.path.join(reports_dir, filenames['files'])
                    csv_file = export_to_csv(all_files, csv_path, 'files')
                    if csv_file:
                        generated_report_files.append(csv_file)
                        quiet_print(f"{Colors.GREEN}[+] CSV (files):{Colors.RESET} {csv_file}")
                if results:
                    csv_path_s = os.path.join(reports_dir, filenames['sensitive'])
                    csv_sensitive = export_to_csv(results, csv_path_s, 'sensitive')
                    if csv_sensitive:
                        generated_report_files.append(csv_sensitive)
                        quiet_print(f"{Colors.GREEN}[+] CSV (sensitive):{Colors.RESET} {csv_sensitive}")
        else:
            quiet_print(f"{Colors.YELLOW}[*] No report generated (List shares mode or no results).{Colors.RESET}")
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Interrupted during report generation{Colors.RESET}")
    except (IOError, OSError) as e:
        from jesur.utils.logger import log_error
        log_error(f"IO error saving reports: {e}")
        print(f"\n{Colors.RED}[!] Error saving reports: {e}{Colors.RESET}")
    except Exception as e:
        from jesur.utils.logger import log_error
        log_error(f"Unexpected error saving reports: {e}", exc_info=True)
        print(f"\n{Colors.RED}[!] Error saving reports: {e}{Colors.RESET}")
        if args.verbose:
            traceback.print_exc()

    downloaded_paths: List[str] = []
    download_root = os.path.abspath(os.path.join(out_base, 'out_download'))
    for result in results:
        relative_download = result.get('downloaded_file')
        if not relative_download:
            continue
        candidate = resolve_path_within(download_root, str(relative_download))
        if (
            candidate is not None
            and os.path.isfile(candidate)
            and not os.path.islink(candidate)
            and candidate not in downloaded_paths
        ):
            downloaded_paths.append(candidate)

    if downloaded_paths and not args.no_evidence_manifest:
        from jesur.utils.evidence import write_evidence_manifest
        manifest_path = os.path.join(reports_dir, f"{args.output_name}_evidence_manifest.json")
        try:
            write_evidence_manifest(results, out_base, manifest_path, scan_id)
            generated_report_files.append(manifest_path)
            quiet_print(f"{Colors.GREEN}[+] Evidence manifest:{Colors.RESET} {manifest_path}")
        except OSError as e:
            from jesur.utils.logger import log_error
            log_error(f"Cannot write evidence manifest: {e}")
            print(f"{Colors.RED}[!] Cannot write evidence manifest: {e}{Colors.RESET}")

    if args.encrypt_output and encryption_passphrase:
        from jesur.utils.encryption import encrypt_file
        try:
            encrypted_files = [
                encrypt_file(path, encryption_passphrase)
                for path in [*downloaded_paths, *generated_report_files]
                if os.path.isfile(path)
            ]
            quiet_print(
                f"{Colors.GREEN}[+] Encrypted output files:{Colors.RESET} {len(encrypted_files)}"
            )
            for encrypted_path in encrypted_files:
                quiet_print(f"    {encrypted_path}")
        except (OSError, ValueError) as e:
            from jesur.utils.logger import log_error
            log_error(f"Output encryption failed: {e}", exc_info=True)
            print(f"{Colors.RED}[!] Output encryption failed: {e}{Colors.RESET}")

    if budget_manager is not None:
        budget_manager.shutdown()


if __name__ == "__main__":
    main()
