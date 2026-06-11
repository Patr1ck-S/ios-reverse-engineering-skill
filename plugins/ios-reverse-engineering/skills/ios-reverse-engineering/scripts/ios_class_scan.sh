#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 [output_dir]" >&2
}

abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s\n' "$(pwd -P)/$1" ;;
  esac
}

if [ "$#" -gt 1 ]; then
  usage
  exit 2
fi

outdir="${1:-ios_analysis_out}"
outdir="$(abs_path "$outdir")"
macho_dir="$outdir/macho"
scan_dir="$outdir/class-scan"

if [ ! -d "$macho_dir" ]; then
  echo "Mach-O analysis directory not found: $macho_dir" >&2
  exit 1
fi

mkdir -p "$scan_dir"
: > "$scan_dir/objc-classes.txt"
: > "$scan_dir/objc-selectors.txt"
: > "$scan_dir/swift-symbols.txt"
: > "$scan_dir/swift-demangled.txt"
: > "$scan_dir/framework-clues.txt"

for item_dir in "$macho_dir"/[0-9][0-9][0-9]_*; do
  [ -d "$item_dir" ] || continue
  label="$(basename "$item_dir")"

  if [ -f "$item_dir/nm-defined.txt" ] || [ -f "$item_dir/nm-undefined.txt" ]; then
    {
      cat "$item_dir/nm-defined.txt" "$item_dir/nm-undefined.txt" 2>/dev/null | \
        grep -E '(_OBJC_CLASS_\$_|_OBJC_METACLASS_\$_|OBJC_CLASS_\$_|OBJC_METACLASS_\$_)' || true
    } | sed "s|^|$label	|" >> "$scan_dir/objc-classes.txt"

    {
      cat "$item_dir/nm-defined.txt" "$item_dir/nm-undefined.txt" 2>/dev/null | \
        grep -E '(\$s|_\$s|_TtC|__T|swift[A-Za-z_]+)' || true
    } | sed "s|^|$label	|" >> "$scan_dir/swift-symbols.txt"
  fi

  if [ -f "$item_dir/swift-demangled.txt" ]; then
    sed "s|^|$label	|" "$item_dir/swift-demangled.txt" >> "$scan_dir/swift-demangled.txt"
  fi

  if [ -f "$item_dir/strings.txt" ]; then
    {
      grep -E '^[A-Za-z_][A-Za-z0-9_]*(:[A-Za-z_][A-Za-z0-9_]*:*)+$' "$item_dir/strings.txt" || true
    } | sed "s|^|$label	|" >> "$scan_dir/objc-selectors.txt"

    {
      grep -E 'Alamofire|AFNetworking|URLSession|NSURLSession|Apollo|GraphQL|SocketRocket|Starscream|Firebase|ReactNative|RCTBridge|Flutter|UnityFramework|WKWebView|Cordova|Capacitor|Realm|SQLCipher|Keychain|CryptoKit|CommonCrypto' "$item_dir/strings.txt" || true
      grep -E 'UIKit|SwiftUI|Foundation|Security.framework|Network.framework|CFNetwork|StoreKit|PassKit|CoreBluetooth|CoreLocation|AVFoundation|Photos.framework' "$item_dir/otool-linked-libraries.txt" 2>/dev/null || true
    } | sort -u | sed "s|^|$label	|" >> "$scan_dir/framework-clues.txt"
  fi
done

for f in "$scan_dir"/*.txt; do
  [ -f "$f" ] || continue
  sort -u "$f" -o "$f"
done

echo "Objective-C and Swift trace scan written to $scan_dir"
