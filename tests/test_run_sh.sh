#!/usr/bin/env bash

set -Eeuo pipefail

TEST_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly TEST_ROOT
# shellcheck disable=SC1091
source "$TEST_ROOT/run.sh"

detect_distro
detect_package_manager

[[ -n "$PACKAGE_MANAGER" ]]
if [[ -n "${EXPECTED_MANAGER:-}" ]]; then
    [[ "$PACKAGE_MANAGER" == "$EXPECTED_MANAGER" ]]
fi

for capability in python venv pip libmagic; do
    [[ -n "$(package_for_capability "$capability")" ]]
done

printf 'Launcher mapping validated: %s -> %s\n' "$DISTRO_ID" "$PACKAGE_MANAGER"
