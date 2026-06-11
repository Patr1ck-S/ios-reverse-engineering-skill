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

plist_raw() {
  local plist="$1"
  local key="$2"
  plutil -extract "$key" raw -o - "$plist" 2>/dev/null || true
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage
  exit 2
fi

target="$1"
outdir="${2:-ios_analysis_out}"
outdir="$(abs_path "$outdir")"

"$script_dir/ios_unpack.sh" "$target" "$outdir" >/dev/null
# shellcheck disable=SC1090
source "$outdir/paths.env"

fingerprint_dir="$outdir/fingerprint"
mkdir -p "$fingerprint_dir"

info_plist=""
if [ -n "${APP_PATH:-}" ] && [ -f "$APP_PATH/Info.plist" ]; then
  info_plist="$APP_PATH/Info.plist"
elif [ -n "${FRAMEWORK_PATH:-}" ] && [ -f "$FRAMEWORK_PATH/Info.plist" ]; then
  info_plist="$FRAMEWORK_PATH/Info.plist"
fi

bundle_id=""
bundle_name=""
bundle_executable=""
short_version=""
build_version=""

if [ -n "$info_plist" ]; then
  plutil -p "$info_plist" > "$fingerprint_dir/info.plist.txt" 2>&1 || true
  plutil -convert json -o "$fingerprint_dir/info.plist.json" "$info_plist" 2>/dev/null || true

  bundle_id="$(plist_raw "$info_plist" CFBundleIdentifier)"
  bundle_name="$(plist_raw "$info_plist" CFBundleName)"
  if [ -z "$bundle_name" ]; then
    bundle_name="$(plist_raw "$info_plist" CFBundleDisplayName)"
  fi
  bundle_executable="$(plist_raw "$info_plist" CFBundleExecutable)"
  short_version="$(plist_raw "$info_plist" CFBundleShortVersionString)"
  build_version="$(plist_raw "$info_plist" CFBundleVersion)"
else
  echo "No Info.plist found for target mode ${MODE:-unknown}." > "$fingerprint_dir/info.plist.txt"
fi

{
  echo "mode: ${MODE:-unknown}"
  echo "target: ${TARGET:-}"
  echo "bundle_id: $bundle_id"
  echo "bundle_name: $bundle_name"
  echo "bundle_executable: $bundle_executable"
  echo "short_version: $short_version"
  echo "build_version: $build_version"
  echo "app_path: ${APP_PATH:-}"
  echo "framework_path: ${FRAMEWORK_PATH:-}"
  echo "binary_path: ${BINARY_PATH:-}"
  echo "dsym_path: ${DSYM_PATH:-}"
} > "$fingerprint_dir/bundle-summary.txt"

entitlements_plist="$fingerprint_dir/entitlements.plist"
entitlements_json="$fingerprint_dir/entitlements.json"
entitlements_txt="$fingerprint_dir/entitlements.txt"
: > "$entitlements_txt"

sign_target=""
if [ -n "${APP_PATH:-}" ]; then
  sign_target="$APP_PATH"
elif [ -n "${FRAMEWORK_PATH:-}" ]; then
  sign_target="$FRAMEWORK_PATH"
elif [ -n "${BINARY_PATH:-}" ]; then
  sign_target="$BINARY_PATH"
fi

if [ -n "$sign_target" ]; then
  if codesign -d --entitlements :- "$sign_target" > "$entitlements_plist" 2>/dev/null; then
    plutil -p "$entitlements_plist" > "$entitlements_txt" 2>&1 || true
    plutil -convert json -o "$entitlements_json" "$entitlements_plist" 2>/dev/null || true
  else
    echo "No entitlements found or codesign could not read entitlements from: $sign_target" > "$entitlements_txt"
    rm -f "$entitlements_plist" "$entitlements_json"
  fi
fi

: > "$fingerprint_dir/embedded-frameworks.txt"
: > "$fingerprint_dir/embedded-dylibs.txt"
: > "$fingerprint_dir/app-extensions.txt"
: > "$fingerprint_dir/binaries.txt"

if [ -n "${APP_PATH:-}" ]; then
  find "$APP_PATH/Frameworks" -maxdepth 1 -type d -name '*.framework' 2>/dev/null | sort > "$fingerprint_dir/embedded-frameworks.txt" || true
  find "$APP_PATH/Frameworks" -maxdepth 1 -type f -name '*.dylib' 2>/dev/null | sort > "$fingerprint_dir/embedded-dylibs.txt" || true
  find "$APP_PATH/PlugIns" -maxdepth 1 -type d -name '*.appex' 2>/dev/null | sort > "$fingerprint_dir/app-extensions.txt" || true

  if [ -n "$bundle_executable" ] && [ -f "$APP_PATH/$bundle_executable" ]; then
    echo "$APP_PATH/$bundle_executable" >> "$fingerprint_dir/binaries.txt"
  fi
  while IFS= read -r fw; do
    fw_base="$(basename "$fw" .framework)"
    [ -f "$fw/$fw_base" ] && echo "$fw/$fw_base" >> "$fingerprint_dir/binaries.txt"
  done < "$fingerprint_dir/embedded-frameworks.txt"
  cat "$fingerprint_dir/embedded-dylibs.txt" >> "$fingerprint_dir/binaries.txt"
elif [ -n "${BINARY_PATH:-}" ]; then
  echo "$BINARY_PATH" > "$fingerprint_dir/binaries.txt"
fi

if [ -n "${DSYM_PATH:-}" ]; then
  find "$DSYM_PATH/Contents/Resources/DWARF" -type f 2>/dev/null | sort >> "$fingerprint_dir/binaries.txt" || true
fi

sort -u "$fingerprint_dir/binaries.txt" -o "$fingerprint_dir/binaries.txt"

python3 - "$fingerprint_dir" <<'PY'
import json
import plistlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
info = root / "info.plist.json"
ent = root / "entitlements.json"

def load_json(path):
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}

info_obj = load_json(info)
ent_obj = load_json(ent)

schemes = []
for item in info_obj.get("CFBundleURLTypes", []) or []:
    for scheme in item.get("CFBundleURLSchemes", []) or []:
        schemes.append(str(scheme))

associated = []
for value in ent_obj.get("com.apple.developer.associated-domains", []) or []:
    associated.append(str(value))
for value in info_obj.get("com.apple.developer.associated-domains", []) or []:
    associated.append(str(value))

app_groups = [str(v) for v in ent_obj.get("com.apple.security.application-groups", []) or []]
keychain_groups = [str(v) for v in ent_obj.get("keychain-access-groups", []) or []]

(root / "url-schemes.txt").write_text("\n".join(sorted(set(schemes))) + ("\n" if schemes else ""))
(root / "associated-domains.txt").write_text("\n".join(sorted(set(associated))) + ("\n" if associated else ""))
(root / "app-groups.txt").write_text("\n".join(sorted(set(app_groups))) + ("\n" if app_groups else ""))
(root / "keychain-groups.txt").write_text("\n".join(sorted(set(keychain_groups))) + ("\n" if keychain_groups else ""))
PY

echo "Fingerprint written to $fingerprint_dir"
