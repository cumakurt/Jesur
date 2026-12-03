#!/bin/sh
# shellcheck shell=bash

# A few minimal installations do not ship Bash. Bootstrap only this script
# runtime, using an already available native package manager.
if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi

    run_bootstrap_as_root() {
        if [ "$(id -u)" -eq 0 ]; then
            "$@"
        elif command -v sudo >/dev/null 2>&1; then
            sudo "$@"
        else
            return 126
        fi
    }

    if command -v apt-get >/dev/null 2>&1; then
        run_bootstrap_as_root apt-get update -qq &&
            run_bootstrap_as_root env DEBIAN_FRONTEND=noninteractive \
                apt-get install -y -qq --no-install-recommends bash
    elif command -v dnf >/dev/null 2>&1; then
        run_bootstrap_as_root dnf install -y -q bash
    elif command -v yum >/dev/null 2>&1; then
        run_bootstrap_as_root yum install -y -q bash
    elif command -v pacman >/dev/null 2>&1; then
        run_bootstrap_as_root pacman -S --needed --noconfirm bash
    elif command -v zypper >/dev/null 2>&1; then
        run_bootstrap_as_root zypper --non-interactive --quiet install --no-recommends bash
    elif command -v apk >/dev/null 2>&1; then
        run_bootstrap_as_root apk add --quiet bash
    elif command -v emerge >/dev/null 2>&1; then
        run_bootstrap_as_root emerge --quiet-build=y --noreplace app-shells/bash
    fi

    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi
    printf '[!] Bash could not be installed automatically; install Bash with administrator privileges.\n' >&2
    exit 1
fi

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
readonly SCRIPT_PATH
readonly PROJECT_DIR="${SCRIPT_PATH%/*}"
readonly VENV_DIR="$PROJECT_DIR/.venv"
readonly REQUIREMENTS_FILE="$PROJECT_DIR/requirements.txt"
readonly DEPENDENCY_STATE_FILE="$VENV_DIR/.jesur-requirements.sha256"
readonly MIN_PYTHON_VERSION="3.10"

DISTRO_ID="unknown"
DISTRO_LIKE=""
PACKAGE_MANAGER=""
PYTHON_BIN=""
declare -a MISSING_CAPABILITIES=()
declare -a SYSTEM_PACKAGES=()
declare -a PRIVILEGE_CMD=()

info() {
    printf '[+] %s\n' "$*"
}

warn() {
    printf '[!] %s\n' "$*" >&2
}

die() {
    warn "$*"
    exit 1
}

detect_distro() {
    [[ "$(uname -s)" == "Linux" ]] || die "This launcher supports Linux systems only."

    if [[ -r /etc/os-release ]]; then
        # os-release is a root-owned, shell-compatible key/value file.
        # shellcheck disable=SC1091
        source /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_LIKE="${ID_LIKE:-}"
    fi

    DISTRO_ID="${DISTRO_ID,,}"
    DISTRO_LIKE="${DISTRO_LIKE,,}"
}

manager_is_available() {
    case "$1" in
        apt) command -v apt-get >/dev/null 2>&1 ;;
        dnf|yum|pacman|zypper|apk|emerge) command -v "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

select_rpm_manager() {
    if manager_is_available dnf; then
        PACKAGE_MANAGER="dnf"
    elif manager_is_available yum; then
        PACKAGE_MANAGER="yum"
    fi
}

detect_package_manager() {
    case "$DISTRO_ID" in
        debian|ubuntu|kali|linuxmint|pop)
            PACKAGE_MANAGER="apt"
            ;;
        fedora|rhel|rocky|almalinux|centos)
            select_rpm_manager
            ;;
        arch|manjaro|endeavouros)
            PACKAGE_MANAGER="pacman"
            ;;
        opensuse*|sles|sled|suse)
            PACKAGE_MANAGER="zypper"
            ;;
        alpine)
            PACKAGE_MANAGER="apk"
            ;;
        gentoo)
            PACKAGE_MANAGER="emerge"
            ;;
    esac

    if [[ -z "$PACKAGE_MANAGER" ]]; then
        case " $DISTRO_LIKE " in
            *" debian "*|*" ubuntu "*) PACKAGE_MANAGER="apt" ;;
            *" fedora "*|*" rhel "*|*" centos "*) select_rpm_manager ;;
            *" arch "*) PACKAGE_MANAGER="pacman" ;;
            *" suse "*|*" opensuse "*) PACKAGE_MANAGER="zypper" ;;
            *" alpine "*) PACKAGE_MANAGER="apk" ;;
            *" gentoo "*) PACKAGE_MANAGER="emerge" ;;
        esac
    fi

    if [[ -n "$PACKAGE_MANAGER" ]] && ! manager_is_available "$PACKAGE_MANAGER"; then
        PACKAGE_MANAGER=""
    fi

    if [[ -z "$PACKAGE_MANAGER" ]]; then
        local candidate
        for candidate in apt dnf yum pacman zypper apk emerge; do
            if manager_is_available "$candidate"; then
                PACKAGE_MANAGER="$candidate"
                break
            fi
        done
    fi
}

python_is_compatible() {
    local candidate="$1"
    "$candidate" - "$MIN_PYTHON_VERSION" <<'PY' >/dev/null 2>&1
import sys

minimum = tuple(int(part) for part in sys.argv[1].split("."))
raise SystemExit(0 if sys.version_info[:2] >= minimum else 1)
PY
}

find_python() {
    local candidate
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1 && python_is_compatible "$candidate"; then
            PYTHON_BIN="$(command -v "$candidate")"
            return 0
        fi
    done
    return 1
}

add_missing_capability() {
    MISSING_CAPABILITIES+=("$1")
}

check_system_dependencies() {
    MISSING_CAPABILITIES=()

    if ! find_python; then
        add_missing_capability "python"
        add_missing_capability "venv"
        add_missing_capability "pip"
        add_missing_capability "libmagic"
        return
    fi

    "$PYTHON_BIN" -c 'import venv, ensurepip' >/dev/null 2>&1 || add_missing_capability "venv"
    "$PYTHON_BIN" -m pip --version >/dev/null 2>&1 || add_missing_capability "pip"
    "$PYTHON_BIN" - <<'PY' >/dev/null 2>&1 || add_missing_capability "libmagic"
import ctypes.util

raise SystemExit(0 if ctypes.util.find_library("magic") else 1)
PY
}

package_for_capability() {
    local capability="$1"
    case "$PACKAGE_MANAGER:$capability" in
        apt:python) printf '%s\n' python3 ;;
        apt:venv) printf '%s\n' python3-venv ;;
        apt:pip) printf '%s\n' python3-pip ;;
        apt:libmagic) printf '%s\n' libmagic1 ;;

        dnf:python|yum:python) printf '%s\n' python3 ;;
        dnf:venv|yum:venv) printf '%s\n' python3 ;;
        dnf:pip|yum:pip) printf '%s\n' python3-pip ;;
        dnf:libmagic|yum:libmagic) printf '%s\n' file-libs ;;

        pacman:python|pacman:venv) printf '%s\n' python ;;
        pacman:pip) printf '%s\n' python-pip ;;
        pacman:libmagic) printf '%s\n' file ;;

        zypper:python|zypper:venv) printf '%s\n' python3 ;;
        zypper:pip) printf '%s\n' python3-pip ;;
        zypper:libmagic) printf '%s\n' file ;;

        apk:python|apk:venv) printf '%s\n' python3 ;;
        apk:pip) printf '%s\n' py3-pip ;;
        apk:libmagic) printf '%s\n' libmagic ;;

        emerge:python|emerge:venv) printf '%s\n' dev-lang/python ;;
        emerge:pip) printf '%s\n' dev-python/pip ;;
        emerge:libmagic) printf '%s\n' sys-apps/file ;;
        *) return 1 ;;
    esac
}

add_system_package() {
    local package="$1"
    local existing
    for existing in "${SYSTEM_PACKAGES[@]}"; do
        [[ "$existing" == "$package" ]] && return
    done
    SYSTEM_PACKAGES+=("$package")
}

resolve_system_packages() {
    SYSTEM_PACKAGES=()
    local capability package
    for capability in "${MISSING_CAPABILITIES[@]}"; do
        package="$(package_for_capability "$capability")" || return 1
        add_system_package "$package"
    done
}

check_privileges() {
    PRIVILEGE_CMD=()
    if (( EUID == 0 )); then
        return
    fi
    command -v sudo >/dev/null 2>&1 || die "Missing system packages require root privileges, but sudo was not found."
    PRIVILEGE_CMD=(sudo)
}

install_system_packages() {
    ((${#SYSTEM_PACKAGES[@]} > 0)) || return 0
    check_privileges
    info "Installing missing system packages"

    case "$PACKAGE_MANAGER" in
        apt)
            "${PRIVILEGE_CMD[@]}" apt-get update -qq
            "${PRIVILEGE_CMD[@]}" env DEBIAN_FRONTEND=noninteractive \
                apt-get install -y -qq --no-install-recommends "${SYSTEM_PACKAGES[@]}"
            ;;
        dnf)
            "${PRIVILEGE_CMD[@]}" dnf install -y -q "${SYSTEM_PACKAGES[@]}"
            ;;
        yum)
            "${PRIVILEGE_CMD[@]}" yum install -y -q "${SYSTEM_PACKAGES[@]}"
            ;;
        pacman)
            "${PRIVILEGE_CMD[@]}" pacman -S --needed --noconfirm "${SYSTEM_PACKAGES[@]}"
            ;;
        zypper)
            "${PRIVILEGE_CMD[@]}" zypper --non-interactive --quiet install \
                --no-recommends "${SYSTEM_PACKAGES[@]}"
            ;;
        apk)
            "${PRIVILEGE_CMD[@]}" apk add --quiet "${SYSTEM_PACKAGES[@]}"
            ;;
        emerge)
            "${PRIVILEGE_CMD[@]}" emerge --quiet-build=y --noreplace "${SYSTEM_PACKAGES[@]}"
            ;;
        *)
            die "No supported package manager was found."
            ;;
    esac
}

ensure_system_dependencies() {
    check_system_dependencies
    ((${#MISSING_CAPABILITIES[@]} > 0)) || return 0

    if [[ -z "$PACKAGE_MANAGER" ]] || ! resolve_system_packages; then
        warn "The Linux distribution could not be supported automatically."
        die "Missing components: ${MISSING_CAPABILITIES[*]}"
    fi

    install_system_packages
    check_system_dependencies
    ((${#MISSING_CAPABILITIES[@]} == 0)) || \
        die "Components are still missing after installation: ${MISSING_CAPABILITIES[*]}"
}

handoff_root_runtime() {
    (( EUID == 0 )) || return 0

    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]] && command -v sudo >/dev/null 2>&1; then
        info "Restarting the application as the invoking user"
        exec sudo -u "$SUDO_USER" -- "$SCRIPT_PATH" "$@"
    fi

    die "The application must not run as root. Restart the script as a regular user."
}

venv_is_valid() {
    [[ -x "$VENV_DIR/bin/python" && -r "$VENV_DIR/bin/activate" ]] || return 1
    "$VENV_DIR/bin/python" - "$MIN_PYTHON_VERSION" <<'PY' >/dev/null 2>&1 || return 1
import pathlib
import sys

minimum = tuple(int(part) for part in sys.argv[1].split("."))
config = {}
for line in pathlib.Path(sys.prefix, "pyvenv.cfg").read_text().splitlines():
    key, separator, value = line.partition("=")
    if separator:
        config[key.strip().lower()] = value.strip()
version = ".".join(map(str, sys.version_info[:2]))
valid = (
    sys.prefix != sys.base_prefix
    and sys.version_info[:2] >= minimum
    and config.get("include-system-site-packages", "").lower() == "false"
    and ".".join(config.get("version", "").split(".")[:2]) == version
)
raise SystemExit(0 if valid else 1)
PY
    "$VENV_DIR/bin/python" -m pip --version >/dev/null 2>&1
}

setup_environment() {
    if [[ -e "$VENV_DIR" ]] && ! venv_is_valid; then
        local backup_path
        backup_path="$VENV_DIR.broken.$(date +%Y%m%d%H%M%S).$$"
        warn "The existing .venv is invalid; moving it to: ${backup_path##*/}"
        mv -- "$VENV_DIR" "$backup_path"
    fi

    if [[ ! -e "$VENV_DIR" ]]; then
        info "Creating Python environment"
        "$PYTHON_BIN" -m venv "$VENV_DIR"
    else
        info "Environment ready"
    fi

    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
}

dependency_hash() {
    "$VENV_DIR/bin/python" - "$REQUIREMENTS_FILE" <<'PY'
import hashlib
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
print(hashlib.sha256(path.read_bytes()).hexdigest())
PY
}

dependencies_are_healthy() {
    "$VENV_DIR/bin/python" -m pip check --quiet >/dev/null 2>&1 || return 1
    "$VENV_DIR/bin/python" - <<'PY' >/dev/null 2>&1
import docx
import cryptography
import jinja2
import magic
import openpyxl
import pdfplumber
import requests
import smb
PY
}

install_app_dependencies() {
    [[ -f "$REQUIREMENTS_FILE" ]] || die "Dependency file not found: requirements.txt"

    local current_hash saved_hash=""
    current_hash="$(dependency_hash)"
    if [[ -r "$DEPENDENCY_STATE_FILE" ]]; then
        IFS= read -r saved_hash < "$DEPENDENCY_STATE_FILE" || true
    fi

    if [[ "$saved_hash" == "$current_hash" ]] && dependencies_are_healthy; then
        info "Dependencies ready"
        return
    fi

    info "Installing Python dependencies"
    "$VENV_DIR/bin/python" -m pip install --disable-pip-version-check --quiet \
        --requirement "$REQUIREMENTS_FILE"
    dependencies_are_healthy || die "Python dependencies could not be verified."
    printf '%s\n' "$current_hash" > "$DEPENDENCY_STATE_FILE"
}

run_application() {
    local entrypoint="$PROJECT_DIR/Jesur.py"
    [[ -f "$entrypoint" ]] || die "Application entry point not found: Jesur.py"
    info "Starting application"
    cd -- "$PROJECT_DIR"
    exec "$VENV_DIR/bin/python" "$entrypoint" "$@"
}

main() {
    detect_distro
    detect_package_manager
    ensure_system_dependencies
    handoff_root_runtime "$@"
    setup_environment
    install_app_dependencies
    run_application "$@"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
