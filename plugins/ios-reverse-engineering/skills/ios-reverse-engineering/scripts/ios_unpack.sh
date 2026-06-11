#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target.ipa|App.app|Mach-O|framework|dylib|dSYM> [output_dir]" >&2
}

abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s\n' "$(pwd -P)/$1" ;;
  esac
}

write_env() {
  local env_file="$1"
  shift
  : > "$env_file"
  while [ "$#" -gt 0 ]; do
    local key="$1"
    local value="$2"
    printf '%s=%q\n' "$key" "$value" >> "$env_file"
    shift 2
  done
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage
  exit 2
fi

target="$(abs_path "$1")"
outdir="${2:-ios_analysis_out}"
outdir="$(abs_path "$outdir")"

if [ ! -e "$target" ]; then
  echo "Target does not exist: $target" >&2
  exit 1
fi

mkdir -p "$outdir"
mkdir -p "$outdir/unpacked"

mode="unknown"
app_path=""
ipa_path=""
binary_path=""
framework_path=""
dsym_path=""

base="$(basename "$target")"

if [ -f "$target" ] && [[ "$base" == *.ipa ]]; then
  mode="ipa"
  ipa_path="$target"
  ipa_out="$outdir/unpacked/ipa"
  rm -rf "$ipa_out"
  mkdir -p "$ipa_out"
  unzip -q "$target" -d "$ipa_out"
  app_path="$(find "$ipa_out/Payload" -maxdepth 1 -type d -name '*.app' 2>/dev/null | head -n 1 || true)"
  if [ -z "$app_path" ]; then
    echo "No .app bundle found under IPA Payload: $target" >&2
    exit 1
  fi
elif [ -d "$target" ] && [[ "$base" == *.app ]]; then
  mode="app"
  app_path="$target"
elif [ -d "$target" ] && [[ "$base" == *.framework ]]; then
  mode="framework"
  framework_path="$target"
  framework_name="${base%.framework}"
  if [ -f "$target/$framework_name" ]; then
    binary_path="$target/$framework_name"
  else
    binary_path="$(find "$target" -maxdepth 1 -type f | while IFS= read -r f; do file "$f" | grep -q 'Mach-O' && printf '%s\n' "$f" && break; done || true)"
  fi
elif [ -d "$target" ] && [[ "$base" == *.dSYM ]]; then
  mode="dsym"
  dsym_path="$target"
  binary_path="$(find "$target/Contents/Resources/DWARF" -type f 2>/dev/null | head -n 1 || true)"
elif [ -d "$target" ]; then
  app_path="$(find "$target" -maxdepth 3 -type d -name '*.app' 2>/dev/null | head -n 1 || true)"
  if [ -n "$app_path" ]; then
    mode="app"
  else
    echo "Directory is not an .app, .framework, .dSYM, or container with an .app: $target" >&2
    exit 1
  fi
elif [ -f "$target" ]; then
  mode="binary"
  binary_path="$target"
else
  echo "Unsupported target: $target" >&2
  exit 1
fi

write_env "$outdir/paths.env" \
  TARGET "$target" \
  OUTDIR "$outdir" \
  MODE "$mode" \
  IPA_PATH "$ipa_path" \
  APP_PATH "$app_path" \
  BINARY_PATH "$binary_path" \
  FRAMEWORK_PATH "$framework_path" \
  DSYM_PATH "$dsym_path"

{
  echo "target: $target"
  echo "mode: $mode"
  [ -n "$ipa_path" ] && echo "ipa_path: $ipa_path"
  [ -n "$app_path" ] && echo "app_path: $app_path"
  [ -n "$framework_path" ] && echo "framework_path: $framework_path"
  [ -n "$dsym_path" ] && echo "dsym_path: $dsym_path"
  [ -n "$binary_path" ] && echo "binary_path: $binary_path"
  echo "output_dir: $outdir"
} > "$outdir/unpack-summary.txt"

cat "$outdir/unpack-summary.txt"
