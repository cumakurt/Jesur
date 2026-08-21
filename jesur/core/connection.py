import hashlib
import hmac
import ipaddress
import os
import socket
import threading
import types
from threading import Lock
from time import sleep
from functools import wraps
from typing import Optional, Callable, Any, Tuple
from smb.SMBConnection import SMBConnection
from jesur.core.context import shutdown_flag
from jesur.utils.errors import compact_exception_message
import smb.base
import smb.ntlm


def _hmac_md5(key: bytes, message: bytes) -> bytes:
    """HMAC-MD5 with an explicit digestmod (required on Python 3.8+)."""
    return hmac.new(key, message, digestmod=hashlib.md5).digest()


def _nt_hash_from_password(password: str) -> bytes:
    """Return the NTLM NT hash (MD4 of UTF-16LE password)."""
    md4 = smb.ntlm.MD4()
    md4.update(password.encode('UTF-16LE'))
    return md4.digest()


def _parse_lm_nt_hash_password(password: str) -> Optional[bytes]:
    """Return NT hash bytes when password is LMHASH:NTHASH, else None."""
    if not isinstance(password, str) or ':' not in password:
        return None
    parts = password.split(':')
    if len(parts) != 2 or len(parts[0]) != 32 or len(parts[1]) != 32:
        return None
    try:
        int(parts[0], 16)
        int(parts[1], 16)
    except ValueError:
        return None
    return bytes.fromhex(parts[1])


def _ntlm_v2_challenge_response(
    nt_hash: bytes,
    user: str,
    server_challenge: bytes,
    server_info: bytes,
    domain: str = '',
    client_challenge: Optional[bytes] = None,
) -> Tuple[bytes, bytes, bytes]:
    """Build NTLMv2 challenge responses without relying on pysmb's hmac calls."""
    if not client_challenge:
        client_challenge = os.urandom(8)
    if len(client_challenge) != 8:
        raise ValueError("NTLM client challenge must be exactly 8 bytes")

    client_timestamp = b'\0' * 8
    response_key = _hmac_md5(nt_hash, (user.upper() + domain).encode('UTF-16LE'))
    temp = b'\x01\x01' + b'\0' * 6 + client_timestamp + client_challenge + b'\0' * 4 + server_info
    ntproofstr = _hmac_md5(response_key, server_challenge + temp)
    nt_challenge_response = ntproofstr + temp
    lm_challenge_response = _hmac_md5(response_key, server_challenge + client_challenge) + client_challenge
    session_key = _hmac_md5(response_key, ntproofstr)
    return nt_challenge_response, lm_challenge_response, session_key


def _create_patched_function():
    """
    Replace pysmb NTLMv2 response generation.

    pysmb 1.2.x still has Python-2-era hmac usage that can raise
    ``TypeError: Missing required argument 'digestmod'`` on modern CPython.
    We also need pass-the-hash support, which upstream does not provide.
    """
    current_func = smb.ntlm.generateChallengeResponseV2
    original_func = getattr(current_func, "_jesur_original", current_func)

    def patched_function(password, user, server_challenge, server_info, domain='', client_challenge=None):
        nt_hash = _parse_lm_nt_hash_password(password)
        if nt_hash is None:
            nt_hash = _nt_hash_from_password(password or '')
        return _ntlm_v2_challenge_response(
            nt_hash,
            user,
            server_challenge,
            server_info,
            domain=domain,
            client_challenge=client_challenge,
        )

    setattr(patched_function, "_jesur_patched", True)
    setattr(patched_function, "_jesur_original", original_func)
    return patched_function


def _ensure_smb_hmac_digestmod() -> None:
    """
    Harden pysmb modules that call hmac.new without a usable digestmod.

    On Python 3.8+, ``hmac.new(key, msg)`` and ``hmac.new(key, msg, None)`` both
    raise TypeError. SMB2 signing must keep SHA-256; NTLM falls back to MD5.
    """
    if getattr(hmac, "_jesur_digestmod_patched", False):
        return

    original_hmac_new = hmac.new

    def compatible_hmac_new(key, msg=None, digestmod=None):
        if digestmod is None:
            digestmod = hashlib.md5
        elif isinstance(digestmod, types.ModuleType):
            # pysmb fallback can bind the sha256 *module* instead of the constructor.
            digestmod = getattr(digestmod, "sha256", None) or getattr(digestmod, "new", None) or hashlib.sha256
        return original_hmac_new(key, msg, digestmod)

    compatible_hmac_new._jesur_original = original_hmac_new  # type: ignore[attr-defined]
    hmac.new = compatible_hmac_new  # type: ignore[assignment]
    hmac._jesur_digestmod_patched = True  # type: ignore[attr-defined]

    # Prefer the stdlib constructor for SMB2 message signing.
    if not callable(getattr(smb.base, "sha256", None)) or isinstance(smb.base.sha256, types.ModuleType):
        smb.base.sha256 = hashlib.sha256


_ensure_smb_hmac_digestmod()

# Always install the current NTLMv2 implementation. Older process-local patches
# from previous Jesur versions must be replaced so password auth does not keep
# calling a digestmod-incompatible pysmb helper.
_PREVIOUS_NTLM_PATCH = smb.ntlm.generateChallengeResponseV2
smb.ntlm.generateChallengeResponseV2 = _create_patched_function()
if not getattr(_PREVIOUS_NTLM_PATCH, "_jesur_patched", False):
    smb.ntlm.generateChallengeResponseV2._jesur_original = _PREVIOUS_NTLM_PATCH  # type: ignore[attr-defined]
else:
    smb.ntlm.generateChallengeResponseV2._jesur_original = getattr(  # type: ignore[attr-defined]
        _PREVIOUS_NTLM_PATCH, "_jesur_original", _PREVIOUS_NTLM_PATCH
    )

# Retry configuration
from jesur.core.constants import (
    RETRY_MAX_ATTEMPTS, RETRY_BASE_DELAY,
    RETRY_MAX_DELAY, RETRY_EXPONENTIAL_BASE
)
RETRY_CONFIG = {
    'max_attempts': RETRY_MAX_ATTEMPTS,
    'base_delay': RETRY_BASE_DELAY,
    'max_delay': RETRY_MAX_DELAY,
    'exponential_base': RETRY_EXPONENTIAL_BASE
}


def retry_on_failure(
    max_attempts: int = RETRY_CONFIG['max_attempts'],
    base_delay: float = RETRY_CONFIG['base_delay'],
    max_delay: float = RETRY_CONFIG['max_delay'],
    exponential_base: float = RETRY_CONFIG['exponential_base']
) -> Callable:
    """Decorator for retrying failed operations with exponential backoff."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            last_exception = None
            for attempt in range(max_attempts):
                try:
                    return func(*args, **kwargs)
                except (socket.timeout, ConnectionError, OSError) as e:
                    last_exception = e
                    if attempt < max_attempts - 1:
                        delay = min(base_delay * (exponential_base ** attempt), max_delay)
                        sleep(delay)
                    else:
                        raise
            if last_exception:
                raise last_exception
        return wrapper
    return decorator

@retry_on_failure(max_attempts=RETRY_MAX_ATTEMPTS, base_delay=RETRY_BASE_DELAY)
def check_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    """
    Check if a port is open on a host with retry mechanism.
    
    Args:
        ip: IP address to check
        port: Port number to check
        timeout: Connection timeout in seconds
        
    Returns:
        True if port is open, False otherwise
    """
    sock = None
    try:
        family = socket.AF_INET
        try:
            parsed_ip = ipaddress.ip_address(ip)
            family = socket.AF_INET6 if isinstance(parsed_ip, ipaddress.IPv6Address) else socket.AF_INET
        except ValueError:
            # Keep IPv4 as safe default for invalid IP strings.
            pass

        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        return result == 0
    except (socket.timeout, ConnectionError, OSError):
        return False
    except Exception as e:
        from jesur.utils.logger import log_debug
        log_debug(f"Unexpected error checking port {port} on {ip}: {e}")
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

class SMBConnectionPool:
    """Thread-safe connection pool for SMB connections with automatic cleanup."""
    
    def __init__(self, max_connections=None):
        from jesur.core.constants import MAX_CONNECTIONS_DEFAULT
        if max_connections is None:
            max_connections = MAX_CONNECTIONS_DEFAULT
        self.max_connections = max_connections
        self.connections = {}
        self.lock = Lock()
        self.connection_semaphore = threading.BoundedSemaphore(max_connections)
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup all connections."""
        self.cleanup_all()
    
    def cleanup_all(self):
        """Cleanup all connections in the pool."""
        with self.lock:
            for key, conn in list(self.connections.items()):
                try:
                    conn.close()
                except (ConnectionError, OSError):
                    # Expected - connection may already be closed
                    pass
                except Exception as e:
                    from jesur.utils.logger import log_debug
                    log_debug(f"Error closing connection during cleanup: {e}")
            self.connections.clear()
            # Reset semaphore by releasing all acquired permits
            while True:
                try:
                    self.connection_semaphore.release()
                except ValueError:
                    break

    def _remove_connection_locked(self, key: str) -> None:
        """Close and remove a pooled connection; caller must hold self.lock."""
        conn = self.connections.pop(key, None)
        if conn:
            try:
                conn.close()
            except (ConnectionError, OSError):
                pass
            except Exception as e:
                from jesur.utils.logger import log_debug
                log_debug(f"Error closing pooled connection: {e}")
            finally:
                try:
                    self.connection_semaphore.release()
                except ValueError:
                    pass
    
    def _create_connection_key(self, ip, username, password, domain, lm_hash=None, nt_hash=None):
        """Create a per-thread connection key without exposing auth material."""
        if lm_hash and nt_hash:
            auth_kind = 'hash'
            auth_material = f"{lm_hash}:{nt_hash}"
        else:
            auth_kind = 'pass'
            auth_material = password or ''
        auth_fingerprint = hashlib.sha256(auth_material.encode()).hexdigest()
        # SMBConnection is not safe for concurrent callers. A connection is
        # therefore owned by the scan thread that acquired it.
        owner = threading.get_ident()
        return f"{ip}:{username}:{domain}:{auth_kind}:{auth_fingerprint}:{owner}"
    
    def get_connection(
        self,
        ip: str,
        username: str,
        password: str,
        domain: str,
        is_direct_tcp: bool,
        timeout: float = 3.0,
        lm_hash: Optional[str] = None,
        nt_hash: Optional[str] = None
    ) -> Optional[Any]:
        # Check shutdown flag before connection attempt
        if shutdown_flag.is_set():
            return None
            
        # Include auth material in the key to avoid reusing a session with different creds
        # Use secure key generation that doesn't expose passwords
        key = self._create_connection_key(ip, username, password, domain, lm_hash, nt_hash)
        
        with self.lock:
            conn = self.connections.get(key)
        if conn:
            if shutdown_flag.is_set():
                return None
            if self._test_connection(conn, timeout=1):
                return conn
            with self.lock:
                if self.connections.get(key) is conn:
                    self._remove_connection_locked(key)
        
        if shutdown_flag.is_set():
            return None
            
        while not shutdown_flag.is_set():
            if self.connection_semaphore.acquire(timeout=0.2):
                break
        else:
            return None
        connected = False
        pooled = False
        conn = None
        try:
            if shutdown_flag.is_set():
                return None
                
            # Detect hash-based authentication (LM:NT format).
            # pysmb (1.2.10) does NOT natively support hash auth.
            # We monkey-patched generateChallengeResponseV2 to handle "LM:NT" format.
            # For NTLMv1 (use_ntlm_v2=False), we need to use the patched function.
            use_ntlm_v2 = True
            using_hashes = (lm_hash and len(lm_hash) == 32) and (nt_hash and len(nt_hash) == 32)
            effective_password = password or ""
            if using_hashes:
                # Try NTLMv2 first (more compatible), fall back to v1 if needed
                # Our monkey-patch handles "LM:NT" format in password field
                use_ntlm_v2 = True  # Try v2 first with hash patch
                effective_password = f"{lm_hash}:{nt_hash}"
                # If v2 fails, we'll try v1 in retry logic

            conn = SMBConnection(
                username,
                effective_password,
                "scanner",
                "remote_server",
                domain=domain,
                use_ntlm_v2=use_ntlm_v2,
                is_direct_tcp=is_direct_tcp
            )
            
            conn.sock_timeout = timeout
            
            # Extra visibility in verbose mode (without exposing credentials)
            from jesur.core import context
            from jesur.utils.logger import log_debug
            if hasattr(context, 'verbose_mode') and context.verbose_mode:
                if using_hashes:
                    log_debug(f"Hash auth detected for {ip}: NTLMv2 enabled (timeout={timeout}s)")
                else:
                    log_debug(f"Password auth for {ip}: NTLMv2 enabled (timeout={timeout}s)")
            
            if shutdown_flag.is_set():
                return None
            
            from jesur.core.constants import SMB_PORT_DIRECT, SMB_PORT_NETBIOS
            port = SMB_PORT_DIRECT if is_direct_tcp else SMB_PORT_NETBIOS
            if conn.connect(ip, port, timeout=timeout):
                connected = True
            
            if shutdown_flag.is_set():
                return None
                
            if connected:
                with self.lock:
                    self.connections[key] = conn
                    pooled = True
                return conn
            
        except (ConnectionError, TimeoutError, OSError) as e:
            # Log network errors in verbose mode
            from jesur.core import context
            from jesur.utils.logger import log_debug, log_error
            if hasattr(context, 'verbose_mode') and context.verbose_mode:
                log_debug(f"Network error connecting to {ip}: {type(e).__name__}: {str(e)}")
            else:
                log_error(f"Network error connecting to {ip}: {type(e).__name__}")
        except Exception as e:
            # Log other errors
            from jesur.core import context
            from jesur.utils.logger import log_debug, log_error
            transient_connection_errors = {"NotConnectedError", "SMBTimeout"}
            if type(e).__name__ in transient_connection_errors:
                # Common transient states in pysmb; keep them out of error stream.
                log_debug(f"Connection not ready for {ip}: {compact_exception_message(e)}")
            elif hasattr(context, 'verbose_mode') and context.verbose_mode:
                log_debug(f"Unexpected connection error for {ip}: {compact_exception_message(e)}")
            else:
                log_error(f"Unexpected connection error for {ip}: {compact_exception_message(e)}")
        finally:
            if not pooled:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception as close_error:
                        from jesur.utils.logger import log_debug
                        log_debug(
                            f"Failed to close unsuccessful connection to {ip}: "
                            f"{compact_exception_message(close_error)}"
                        )
                self.connection_semaphore.release()
        
        return None
    
    def _test_connection(self, conn: Any, timeout: float = 1.0) -> bool:
        """
        Test if connection is still alive.
        
        Args:
            conn: SMB connection object to test
            timeout: Test timeout in seconds
            
        Returns:
            True if connection is alive, False otherwise
        """
        try:
            conn.sock_timeout = timeout
            conn.listShares(timeout=timeout)
            return True
        except (ConnectionError, TimeoutError, OSError):
            return False
        except Exception as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Unexpected error testing connection: {e}")
            return False
    
    def release_connection(
        self,
        ip: str,
        username: str,
        domain: str,
        password: Optional[str] = None,
        lm_hash: Optional[str] = None,
        nt_hash: Optional[str] = None
    ) -> None:
        """
        Release a connection and clean up resources.
        
        Args:
            ip: IP address of the connection
            username: Username used for connection
            domain: Domain used for connection
            password: Password used for connection (optional)
            lm_hash: LM hash used for connection (optional)
            nt_hash: NT hash used for connection (optional)
        """
        # Use same key generation method for consistency
        if password is not None or lm_hash is not None:
            key = self._create_connection_key(ip, username, password or "", domain, lm_hash, nt_hash)
        else:
            # Fallback: try to find connection by partial key match
            key = None
            with self.lock:
                owner_suffix = f":{threading.get_ident()}"
                for k in list(self.connections.keys()):
                    if k.startswith(f"{ip}:{username}:{domain}:") and k.endswith(owner_suffix):
                        key = k
                        break
        
        with self.lock:
            if key and key in self.connections:
                try:
                    self.connections[key].close()
                except (ConnectionError, OSError):
                    # Expected - connection may already be closed
                    pass
                except Exception as e:
                    from jesur.utils.logger import log_debug
                    log_debug(f"Error closing connection during release: {e}")
                finally:
                    if key in self.connections:
                        del self.connections[key]
                    self.connection_semaphore.release()

# Global connection pool
from jesur.core.constants import MAX_CONNECTIONS_DEFAULT
connection_pool = SMBConnectionPool(max_connections=MAX_CONNECTIONS_DEFAULT)
