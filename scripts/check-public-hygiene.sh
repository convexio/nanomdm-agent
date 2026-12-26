#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verify all tracked files are safe for public GitHub mirroring (no private hostnames,
# internal cluster services, personal home paths, or RFC1918/CGNAT URLs).
set -euo pipefail

root=.
license_pattern="Apache License"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) root="${2:?missing value for --root}" ;;
    --license) license_pattern="${2:?missing value for --license}" ;;
    *) echo "error: unknown option: $1" >&2; exit 2 ;;
  esac
  shift 2
done

cd "$root"
git ls-files --error-unmatch LICENSE >/dev/null
grep -q "$license_pattern" LICENSE || {
  echo "error: LICENSE missing $license_pattern header" >&2
  exit 1
}

pattern='(\.hf40\.de|ci-cache[a-z0-9-]*\.forgejo-ci|\.forgejo-ci\.svc(\.cluster\.local)?|edirectory\.local|/var/home/[a-z0-9_-]+/repos|https?://(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)[0-9])'

git ls-files -z | (
  checked=0
  violations=0
  while IFS= read -r -d '' file; do
    checked=$((checked + 1))
    if matches=$(grep -nIE -- "$pattern" "$file"); then
      while IFS= read -r line; do
        [[ "$line" == *"public-hygiene: allow"* ]] && continue
        printf '%s:%s\n' "$file" "$line" >&2
        violations=$((violations + 1))
      done <<< "$matches"
    else
      test "$?" -eq 1 || exit 1
    fi
  done
  if [ "$violations" -gt 0 ]; then
    echo "error: public-hygiene: internal hostname, path, or IP found in tracked files" >&2
    exit 1
  fi
  echo "public-hygiene: $checked tracked files passed"
)
