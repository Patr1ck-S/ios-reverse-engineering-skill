#!/usr/bin/env python3
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_SOURCES = 12

URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>`\\)\]}]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|cn|co|app|dev|ai|cloud|tech|me|tv|cc|xyz|top|info|biz|gov|edu|mil|int|uk|jp|kr|de|fr|au|ca|us)"
    r"(?::\d{2,5})?\b",
    re.IGNORECASE,
)
REST_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])/(?:api|v\d+|graphql|oauth|auth|login|logout|user|users|profile|search|feed|config|"
    r"upload|download|order|orders|pay|payment|items|events|rest|ws|socket|realtime)"
    r"[A-Za-z0-9._~/%?=&:+,@-]{0,200}",
    re.IGNORECASE,
)
GRAPHQL_RE = re.compile(r"\b(graphql|__typename|mutation\s+[A-Za-z_]|query\s+[A-Za-z_]|subscription\s+[A-Za-z_]|Apollo[A-Za-z]*)\b", re.IGNORECASE)
WEBSOCKET_RE = re.compile(r"\b(wss?://|websocket|SocketRocket|Starscream|socket\.io|/socket|/ws|/realtime)\b", re.IGNORECASE)
REST_CLIENT_RE = re.compile(r"\b(Alamofire|AFNetworking|URLSession|NSURLSession|CFNetwork|HTTPMethod|REST|application/json)\b", re.IGNORECASE)

SENSITIVE_QUERY_KEYS = re.compile(r"(token|secret|key|password|passwd|session|auth|credential|cookie|jwt)", re.IGNORECASE)


def usage() -> None:
    print("Usage: ios_api_scan.py [analysis_dir]", file=sys.stderr)


def clean_token(value: str) -> str:
    return value.strip().strip(".,;:!?\"'<>[]{}()")


def sanitize_url(value: str) -> str:
    value = clean_token(value)
    try:
        parts = urlsplit(value)
    except ValueError:
        return value
    if not parts.scheme or not parts.netloc:
        return value
    query_pairs = []
    for key, val in parse_qsl(parts.query, keep_blank_values=True):
        if SENSITIVE_QUERY_KEYS.search(key):
            query_pairs.append((key, "REDACTED"))
        else:
            query_pairs.append((key, val))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query_pairs), parts.fragment))


def looks_like_noise(value: str) -> bool:
    if len(value) > 260:
        return True
    if value.count("%") > 8:
        return True
    if value.startswith("//"):
        return True
    return False


def add_item(store, kind: str, value: str, source: Path, root: Path) -> None:
    value = clean_token(value)
    if not value or looks_like_noise(value):
        return
    if kind == "url":
        value = sanitize_url(value)
    try:
        rel = str(source.relative_to(root))
    except ValueError:
        rel = str(source)
    item = store[kind][value]
    if len(item["sources"]) < MAX_SOURCES:
        item["sources"].append(rel)


def iter_text_files(root: Path):
    skip_names = {"endpoints.json", "analysis-report.md"}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.name in skip_names:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        if path.suffix.lower() in {".ipa", ".app", ".framework", ".dylib", ".a", ".o", ".png", ".jpg", ".jpeg", ".gif", ".pdf"}:
            continue
        yield path


def main() -> int:
    if len(sys.argv) > 2:
        usage()
        return 2

    root = Path(sys.argv[1] if len(sys.argv) == 2 else "ios_analysis_out").resolve()
    if not root.exists():
        print(f"Analysis directory does not exist: {root}", file=sys.stderr)
        return 1

    store = defaultdict(lambda: defaultdict(lambda: {"sources": []}))
    scanned_files = 0

    for path in iter_text_files(root):
        try:
            text = path.read_text(errors="ignore")
        except Exception:
            continue
        scanned_files += 1

        for match in URL_RE.finditer(text):
            add_item(store, "url", match.group(0), path, root)
        for match in DOMAIN_RE.finditer(text):
            add_item(store, "domain", match.group(0), path, root)
        for match in REST_PATH_RE.finditer(text):
            add_item(store, "rest_path", match.group(0), path, root)
        for match in GRAPHQL_RE.finditer(text):
            add_item(store, "graphql_clue", match.group(0), path, root)
        for match in WEBSOCKET_RE.finditer(text):
            add_item(store, "websocket_clue", match.group(0), path, root)
        for match in REST_CLIENT_RE.finditer(text):
            add_item(store, "rest_client_clue", match.group(0), path, root)

    output = {
        "analysis_dir": str(root),
        "safety": {
            "authorized_static_analysis_only": True,
            "do_not_call_discovered_services": True,
            "sensitive_query_values_redacted": True,
        },
        "scanned_files": scanned_files,
        "counts": {},
        "items": {},
    }

    for kind in sorted(store):
        values = []
        for value, meta in sorted(store[kind].items(), key=lambda kv: kv[0].lower()):
            values.append({"value": value, "sources": sorted(set(meta["sources"]))})
        output["items"][kind] = values
        output["counts"][kind] = len(values)

    out_file = root / "endpoints.json"
    out_file.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    print(f"API clue scan written to {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
