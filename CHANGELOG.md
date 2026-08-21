# Changelog

## [2.1.0]

### Added
- Extended sensitive-content discovery with SaaS tokens and checksum-validated financial identifiers.
- Interactive packaged HTML report template with local filtering, pagination, charts, and evidence links.
- High-value file discovery for cloud credentials, Windows/Active Directory artifacts, offensive tool output, backup/export archives, package-manager credentials, and deployment secrets.
- Built-in content signatures for cloud keys, CI/CD tokens, JWTs, basic-auth URLs, database connection strings, and PuTTY/private key material.
- Severity labels for sensitive file and content findings in reports and CSV exports.
- Regression tests for report immutability, CSV hardening, path sanitization, and IPv4 /31 host counting.
- Hard-cancellable per-host worker processes, resumable SQLite checkpoints, and global scan budgets.
- Explicit evidence download policies, SHA-256 manifests, and authenticated report/evidence encryption.
- Versioned custom pattern validation and bounded in-memory ZIP/TAR analysis.
- SMB protocol/signing/NTLM posture reporting, Geo-IP cache lifecycle controls, and structured rotating logs with scan IDs.
- Configurable per-host subtree concurrency using independent SMB sessions.
- CI dependency auditing, CycloneDX SBOM generation, and cross-distribution launcher mapping tests.

### Changed
- Reworked scan scheduling to keep only a bounded number of pending host futures in memory.
- Reset runtime scan state before each CLI run to avoid stale results or shutdown flags in reused processes.
- Scoped file-content cache keys by host and share to avoid cross-host cache collisions.
- Made sensitive filename matching case-insensitive for SMB-style filesystem behavior.
- Added path-aware matching for credential locations such as `.aws/credentials`, `.ssh/id_*`, `.kube/config`, Docker config, Windows registry hives, and AD database files.
- Kept directory traversal active when filename filters are used, so matching files below non-matching directories are still found.
- Aligned package metadata and documentation with Python 3.10+ and version 2.1.0.
- Retained stale Geo-IP data as a reliability fallback when a cache refresh fails.

### Fixed
- Made Ctrl+C cancellation terminate active host workers promptly instead of waiting for host timeouts.
- Hardened evidence path confinement across symlinks and Windows drive boundaries.
- Closed SQLite checkpoint connections on initialization and fingerprint errors.
- Preserved percent signs in INI credentials by disabling unintended interpolation.
- Prevented raw sensitive matches from being printed to terminal output.
- Removed unresolved merge conflict markers from documentation.
- Prevented duplicate sensitive-file and downloaded-file statistics for the same file.
- Fixed a cache cleanup self-deadlock risk under memory pressure.
- Released stale SMB pooled connections when connection health checks fail.
- Escaped fallback HTML report values and avoided mutating report input data.
- Hardened CSV exports against spreadsheet formula injection.
- Treated SMB `OperationFailure` as a permission denial during share access checks instead of an unexpected error.
- Propagated authentication failures from isolated workers to the parent so they
  are counted as failed hosts and remain visible in quiet/structured-log modes.
- Stopped flooding verbose output with per-file filename-pattern skips.
- Detected `NTUSER.DAT` and password-dump filenames/content formats that previously produced no findings.
- Avoided treating SDK/source names such as `credentialprovider.h` as credential files.
- Recorded oversized named credential artifacts instead of dropping them on `--max-size`.
- Processed files in the current directory before descending into subfolders so root artifacts are not delayed behind large trees such as AppData.
- Kept `--scan-archives` active when libmagic labels a ZIP/TAR as octet-stream.
- Printed host timeout and encrypted output paths instead of leaving those results only in verbose logs.
- Replaced pysmb NTLMv2 response generation with an HMAC-MD5 implementation that always supplies `digestmod`, fixing `TypeError: Missing required argument 'digestmod'` on Python 3.13.
- Preserved findings collected before a per-host timeout so HTML/JSON/CSV reports are still written from partial results.
- Raised the default `--host-timeout` to 900 seconds for large shares.
- Retried failed content chunks from the same offset and discarded incomplete
  reads instead of analyzing transport-truncated bytes.
- Preserved aggregate partial snapshots while per-host subtree workers run, so
  one worker cannot replace the recoverable state of its siblings.
- Marked scans partial when directory or content operations remain incomplete
  after retries instead of silently reporting full coverage.

### Security
- Improved SMB download path validation while allowing normal filenames with spaces and punctuation.
- Avoided exposing stale or cross-target cached content in report and evidence workflows.
- Upgraded pinned runtime dependencies to versions with no findings in the current `pip-audit` advisory database.

## [2.0.0]

### Added
- Modern Docker multi-stage build architecture
- Python 3.12 support
- Optimized build process with better caching
- Test infrastructure with pytest
- Type hints for all public API functions
- Comprehensive exception handling improvements
- ErrorMessages class usage throughout codebase
- pytest.ini configuration file
- Test files for common utilities, constants, and scanner functions
- Health check support in Docker
- Non-root user support (optional)

### Changed
- Upgraded base image to Python 3.12-slim
- Improved Docker build performance and reliability
- Enhanced exception handling: replaced bare `except:` with specific exception types
- Enhanced logging consistency: standardized logging across all modules
- Moved magic numbers to constants.py
- Added type hints to all public functions
- Improved docstrings with proper formatting
- Fixed HTML report file download paths (relative path correction)

### Fixed
- Docker build DNS resolution issues
- Silent exception swallowing issues
- Inconsistent error handling patterns
- Missing type information in function signatures
- HTML report download link paths

### Security
- Improved error logging without exposing sensitive information
- Enhanced path traversal protection documentation
- Optional non-root user execution in Docker
