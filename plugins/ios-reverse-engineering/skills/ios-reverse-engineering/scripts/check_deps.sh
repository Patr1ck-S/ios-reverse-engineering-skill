#!/usr/bin/env bash
set -u

required=(
  file
  unzip
  plutil
  strings
  grep
  find
  otool
  nm
  lipo
  codesign
  python3
)

optional=(
  class-dump
  swift-demangle
  jtool2
  rabin2
  r2
  objdump
  dwarfdump
)

missing=0

echo "Required dependencies:"
for cmd in "${required[@]}"; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf '  [ok]      %-16s %s\n' "$cmd" "$(command -v "$cmd")"
  else
    printf '  [missing] %-16s required\n' "$cmd"
    missing=1
  fi
done

echo
echo "Optional dependencies:"
for cmd in "${optional[@]}"; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf '  [ok]      %-16s %s\n' "$cmd" "$(command -v "$cmd")"
  else
    printf '  [missing] %-16s optional; analysis will continue without it\n' "$cmd"
  fi
done

echo
if [ "$missing" -ne 0 ]; then
  echo "One or more required dependencies are missing."
  exit 1
fi

echo "Dependency check passed."
