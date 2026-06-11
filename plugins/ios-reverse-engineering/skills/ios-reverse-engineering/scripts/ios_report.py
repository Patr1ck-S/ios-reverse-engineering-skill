#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def usage() -> None:
    print("Usage: ios_report.py [analysis_dir]", file=sys.stderr)


def read_text(path: Path, limit: int = 12000) -> str:
    if not path.exists():
        return ""
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return ""
    if len(text) > limit:
        return text[:limit] + "\n[truncated]\n"
    return text


def read_lines(path: Path, limit: int = 80):
    text = read_text(path, limit=20000)
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    return lines[:limit]


def load_json(path: Path):
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def bullet_list(lines, empty="None found."):
    if not lines:
        return [f"- {empty}"]
    return [f"- `{line}`" for line in lines]


def section(title: str):
    return [f"## {title}", ""]


def main() -> int:
    if len(sys.argv) > 2:
        usage()
        return 2

    root = Path(sys.argv[1] if len(sys.argv) == 2 else "ios_analysis_out").resolve()
    if not root.exists():
        print(f"Analysis directory does not exist: {root}", file=sys.stderr)
        return 1

    fp = root / "fingerprint"
    macho = root / "macho"
    scan = root / "class-scan"
    endpoints = load_json(root / "endpoints.json")

    md = []
    md += ["# iOS Static Analysis Report", ""]
    md += [
        "> Authorized static analysis only. This report does not validate discovered services, bypass DRM, extract credentials, or perform runtime attacks.",
        "",
    ]

    md += section("Target Summary")
    summary_lines = read_lines(fp / "bundle-summary.txt", limit=80)
    md += bullet_list(summary_lines, empty="Bundle summary was not generated.")
    md += [""]

    md += section("URL Schemes")
    md += bullet_list(read_lines(fp / "url-schemes.txt"), empty="No URL schemes found.")
    md += [""]

    md += section("Associated Domains")
    md += bullet_list(read_lines(fp / "associated-domains.txt"), empty="No associated domains found.")
    md += [""]

    md += section("Entitlements")
    ent_lines = read_lines(fp / "entitlements.txt", limit=120)
    md += ["```text"]
    md += ent_lines if ent_lines else ["No entitlements found or codesign could not read entitlements."]
    md += ["```", ""]

    md += section("Embedded Components")
    md += ["### Frameworks", ""]
    md += bullet_list(read_lines(fp / "embedded-frameworks.txt"), empty="No embedded frameworks found.")
    md += ["", "### Dylibs", ""]
    md += bullet_list(read_lines(fp / "embedded-dylibs.txt"), empty="No embedded dylibs found.")
    md += ["", "### App Extensions", ""]
    md += bullet_list(read_lines(fp / "app-extensions.txt"), empty="No app extensions found.")
    md += [""]

    md += section("Mach-O Inventory")
    inv_lines = read_lines(macho / "binary-inventory.tsv", limit=120)
    md += ["```text"]
    md += inv_lines if inv_lines else ["No Mach-O inventory generated."]
    md += ["```", ""]

    encrypted_notes = []
    if macho.exists():
        for path in sorted(macho.glob("*/encrypted-limits.txt")):
            encrypted_notes.append(f"{path.relative_to(root)}: {read_text(path, limit=1000).strip()}")
    md += section("Encryption Limitations")
    if encrypted_notes:
        md += ["```text"]
        md += encrypted_notes
        md += ["```", ""]
    else:
        md += ["- No nonzero Mach-O `cryptid` values were reported by the generated analysis files.", ""]

    md += section("Objective-C And Swift Traces")
    trace_files = [
        ("Objective-C classes", scan / "objc-classes.txt"),
        ("Objective-C selectors", scan / "objc-selectors.txt"),
        ("Swift symbols", scan / "swift-symbols.txt"),
        ("Framework clues", scan / "framework-clues.txt"),
    ]
    for label, path in trace_files:
        lines = read_lines(path, limit=40)
        md += [f"### {label}", ""]
        md += bullet_list(lines, empty=f"No {label.lower()} found.")
        md += [""]

    md += section("API And Network Clues")
    if endpoints:
        counts = endpoints.get("counts", {})
        md += ["### Counts", ""]
        for key in sorted(counts):
            md += [f"- `{key}`: {counts[key]}"]
        md += [""]
        for key in ["url", "domain", "rest_path", "graphql_clue", "websocket_clue", "rest_client_clue"]:
            values = endpoints.get("items", {}).get(key, [])[:40]
            md += [f"### {key}", ""]
            if not values:
                md += ["- None found."]
            else:
                for item in values:
                    sources = ", ".join(item.get("sources", [])[:3])
                    md += [f"- `{item.get('value', '')}`" + (f"  \n  sources: `{sources}`" if sources else "")]
            md += [""]
    else:
        md += ["- `endpoints.json` was not generated.", ""]

    md += section("Generated Files")
    generated = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            generated.append(str(path.relative_to(root)))
    md += bullet_list(generated[:200], empty="No generated files found.")
    if len(generated) > 200:
        md += [f"- ... {len(generated) - 200} more files omitted from this list."]
    md += [""]

    report = root / "analysis-report.md"
    report.write_text("\n".join(md).rstrip() + "\n")
    print(f"Report written to {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
