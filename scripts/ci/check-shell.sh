#!/usr/bin/env bash
# Syntax-check every shell script in the repository with the interpreter its
# shebang names, and run shellcheck (errors only) when it is installed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

files=(
  bootstrap.sh
  install.sh
  scripts/*.sh
  scripts/lib/*.sh
  scripts/ci/*.sh
  scripts/tests/*.sh
  scripts/etc/init.d/*
  packaging/sdxpinn-cellcore/CONTROL/preinst
  packaging/sdxpinn-cellcore/CONTROL/postinst
  packaging/sdxpinn-cellcore/CONTROL/prerm
  packaging/sdxpinn-cellcore/CONTROL/postrm
)

fail=0
bash_files=()
sh_files=()
for f in "${files[@]}"; do
  [ -f "$f" ] || { echo "missing: $f" >&2; fail=1; continue; }
  first="$(head -n 1 "$f")"
  case "$first" in
    '#!/usr/bin/env bash'* | '#!/bin/bash'*)
      bash -n "$f" || fail=1
      bash_files+=("$f")
      ;;
    '#!/bin/sh'* | '#!/bin/ash'*)
      sh -n "$f" || fail=1
      sh_files+=("$f")
      ;;
    *)
      echo "$f: unexpected first line: $first" >&2
      fail=1
      ;;
  esac
done
echo "syntax: ${#bash_files[@]} bash, ${#sh_files[@]} sh scripts checked"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck --severity=error --shell=bash "${bash_files[@]}" || fail=1
  shellcheck --severity=error --shell=sh "${sh_files[@]}" || fail=1
  echo "shellcheck (severity error): done"
else
  echo "shellcheck not installed: syntax check only"
fi

exit "$fail"
