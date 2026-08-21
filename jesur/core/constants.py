"""
Constants module for JESUR.
Centralizes all magic numbers and configuration constants.
"""

# Threading constants
MAX_THREADS = 100
MIN_THREADS = 10
MAX_PER_HOST_WORKERS = 16
DEFAULT_PER_HOST_WORKERS = 4
DEFAULT_THREADS_SMALL_NETWORK = 10
DEFAULT_THREADS_MEDIUM_NETWORK = 50
SMALL_NETWORK_THRESHOLD = 10
MEDIUM_NETWORK_THRESHOLD = 50

# Timeout constants (in seconds)
TIMEOUT_PORT_SCAN = 3
TIMEOUT_CONNECTION = 3
TIMEOUT_SHARE_LIST = 3
TIMEOUT_FILE_READ = 5
TIMEOUT_FILE_WRITE = 3
TIMEOUT_DIR_LIST = 5
TIMEOUT_AUTH = 2
TIMEOUT_OPERATION = 5
TIMEOUT_HOST_DEFAULT = 900
TIMEOUT_FILE_MINIMUM = 10
TIMEOUT_LARGE_FILE = 30
TIMEOUT_CHUNK_MAX = 3

# File size constants (in bytes)
MAX_FILE_SIZE_DEFAULT = 10 * 1024 * 1024  # 10MB
MAX_READ_BYTES_DEFAULT = 1024 * 1024  # 1MB
CHUNK_SIZE_DEFAULT = 512 * 1024  # 512KB
LARGE_FILE_THRESHOLD = 10 * 1024 * 1024  # 10MB

# Pattern matching constants
MAX_MATCHES_PER_CATEGORY = 20

# Share traversal safety
MAX_DIRECTORY_DEPTH = 128

# Retry configuration
RETRY_MAX_ATTEMPTS = 3
RETRY_BASE_DELAY = 1
RETRY_MAX_DELAY = 10
RETRY_EXPONENTIAL_BASE = 2

# Connection pool constants
# The executor already bounds active hosts. Keep the pool ceiling aligned so
# valid --threads values do not block inside a second, hidden 50-host queue.
MAX_CONNECTIONS_DEFAULT = MAX_THREADS

# SMB ports
SMB_PORT_DIRECT = 445
SMB_PORT_NETBIOS = 139

# Rate limiting
RATE_LIMIT_UNLIMITED = 0

# Network constants
CIDR_DEFAULT_MASK = 32
CIDR_DEFAULT_MASK_V6 = 128
# Reject overly broad IPv6 scans (prefix shorter than this)
MIN_IPV6_PREFIX_FOR_SCAN = 120
# Safety cap when estimating host count (IPv6 /64 etc.)
MAX_HOSTS_PER_SCAN = 1_000_000

# Configuration validation limits
MAX_FILE_SIZE_LIMIT_MULTIPLIER = 10  # Allow up to 10x default max file size
MAX_READ_BYTES_LIMIT_MULTIPLIER = 10  # Allow up to 10x default max read bytes
MAX_FILE_SIZE_LIMIT = MAX_FILE_SIZE_DEFAULT * MAX_FILE_SIZE_LIMIT_MULTIPLIER  # 100MB
MAX_READ_BYTES_LIMIT = MAX_READ_BYTES_DEFAULT * MAX_READ_BYTES_LIMIT_MULTIPLIER  # 10MB

# Progress display constants
PROGRESS_UPDATE_INTERVAL = 0.5  # Update progress every 0.5 seconds
PROGRESS_MONITOR_SLEEP = 0.1  # Sleep interval for progress monitor thread
