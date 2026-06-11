---
description: Run optional IDA Pro MCP assisted iOS Mach-O or IDB analysis.
argument-hint: "<authorized Mach-O|IDA IDB|analysis output dir> [output_dir]"
allowed-tools: Bash, Read, Write, Glob, Grep, LS, mcp__ida__*
---

# Optional IDA MCP iOS Analysis

Use the `ida-assisted-ios-analysis` skill.

Arguments:

- `$1`: authorized Mach-O, IDB, or existing base analysis output directory.
- `$2`: optional output directory. Default: `ios_analysis_out/ida`.

Safety boundary:

- Authorized static analysis only.
- Do not bypass FairPlay DRM, app encryption, certificate pinning, or legal restrictions.
- Do not steal or use tokens, credentials, cookies, or sessions.
- Do not call, fuzz, replay, probe, or attack discovered services.

Workflow:

1. Run `bin/ida-pro-mcp-check`.
2. If `ida-pro-mcp` is missing, explain that IDA-assisted analysis is unavailable and that the base iOS static analysis still works.
3. Ask the user to open the target Mach-O or IDB in IDA if the MCP server requires an active IDA session.
4. Use the MCP server named `ida` to confirm connectivity and loaded metadata.
5. List functions, imports, exports, and strings.
6. Search strings and symbols for `URLSession`, `NSURLRequest`, `Alamofire`, `AFNetworking`, `Apollo`, `GraphQL`, `WebSocket`, `token`, `authorization`, `signature`, `hmac`, `nonce`, and `timestamp`.
7. For endpoint strings, inspect xrefs and map each xref to the containing function.
8. Trace callers and callees for functions that reference endpoint or request-building evidence.
9. Prefer the bundled `scripts/ida_export_template.py` when MCP can run IDAPython or when the user can run it inside IDA.
10. Write `ida-findings.md`, `ida-call-flow.md`, and `ida-network-evidence.json`.

Suggested local checks:

```bash
bin/ida-pro-mcp-check
```

Suggested IDAPython template:

```text
scripts/ida_export_template.py
```
