#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target.ipa|App.app|Mach-O|framework|dylib|dSYM> [output_dir]" >&2
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s\n' "$(pwd -P)/$1" ;;
  esac
}

sanitize_name() {
  printf '%s' "$1" | tr '/ :' '___' | tr -cd 'A-Za-z0-9._-'
}

capture() {
  local outfile="$1"
  shift
  if "$@" > "$outfile" 2>&1; then
    return 0
  fi
  {
    echo
    echo "[warn] command failed: $*"
  } >> "$outfile"
  return 0
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage
  exit 2
fi

target="$1"
outdir="${2:-ios_analysis_out}"
outdir="$(abs_path "$outdir")"

"$script_dir/ios_fingerprint.sh" "$target" "$outdir" >/dev/null
# shellcheck disable=SC1090
source "$outdir/paths.env"

macho_dir="$outdir/macho"
mkdir -p "$macho_dir"

candidate_file="$outdir/fingerprint/binaries.txt"
if [ ! -s "$candidate_file" ]; then
  echo "No binary candidates found. See $outdir/fingerprint/bundle-summary.txt" >&2
  exit 1
fi

inventory="$macho_dir/binary-inventory.tsv"
printf 'index\tpath\tfile_type\tanalysis_dir\n' > "$inventory"

idx=0
while IFS= read -r bin; do
  [ -n "$bin" ] || continue
  [ -f "$bin" ] || continue
  if ! file "$bin" | grep -q 'Mach-O'; then
    continue
  fi

  idx=$((idx + 1))
  safe="$(sanitize_name "$(basename "$bin")")"
  item_dir="$macho_dir/$(printf '%03d' "$idx")_$safe"
  mkdir -p "$item_dir"

  capture "$item_dir/file.txt" file "$bin"
  capture "$item_dir/lipo-info.txt" lipo -info "$bin"
  capture "$item_dir/otool-header.txt" otool -hv "$bin"
  capture "$item_dir/otool-load-commands.txt" otool -l "$bin"
  capture "$item_dir/otool-linked-libraries.txt" otool -L "$bin"
  capture "$item_dir/nm-defined.txt" nm -m "$bin"
  capture "$item_dir/nm-undefined.txt" nm -u "$bin"
  capture "$item_dir/strings.txt" strings "$bin"

  awk '
    /LC_ENCRYPTION_INFO/ { in_enc=1; print; next }
    in_enc && /cryptoff|cryptsize|cryptid/ { print; if ($1 == "cryptid") in_enc=0 }
  ' "$item_dir/otool-load-commands.txt" > "$item_dir/encryption-info.txt" || true

  if grep -E 'cryptid[[:space:]]+[1-9]' "$item_dir/encryption-info.txt" >/dev/null 2>&1; then
    cat > "$item_dir/encrypted-limits.txt" <<EOF
This Mach-O reports a nonzero cryptid in LC_ENCRYPTION_INFO/LC_ENCRYPTION_INFO_64.
Static symbols and strings may be incomplete or misleading.
Do not attempt FairPlay DRM bypass. Use an authorized debug, enterprise, decrypted, or source-derived build for deeper analysis.
EOF
  fi

  if command -v class-dump >/dev/null 2>&1; then
    capture "$item_dir/class-dump-headers.txt" class-dump "$bin"
  fi

  if command -v swift-demangle >/dev/null 2>&1; then
    {
      cat "$item_dir/nm-defined.txt" "$item_dir/nm-undefined.txt" 2>/dev/null | grep -E '(\$s|_\$s|_TtC|__T)' || true
    } | swift-demangle > "$item_dir/swift-demangled.txt" 2>&1 || true
  fi

  file_type="$(cat "$item_dir/file.txt" | tr '\t' ' ' | head -n 1)"
  printf '%s\t%s\t%s\t%s\n' "$idx" "$bin" "$file_type" "$item_dir" >> "$inventory"
done < "$candidate_file"

if [ "$idx" -eq 0 ]; then
  echo "No Mach-O binaries were recognized from candidate list: $candidate_file" >&2
  exit 1
fi

echo "Mach-O analysis written to $macho_dir"
