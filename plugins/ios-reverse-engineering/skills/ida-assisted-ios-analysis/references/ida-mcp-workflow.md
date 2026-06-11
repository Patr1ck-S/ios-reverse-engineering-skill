# IDA MCP Workflow For iOS Mach-O

This reference describes optional IDA Pro MCP analysis for authorized iOS binaries and IDBs. It complements the base static scripts and must not become a hard dependency.

## Preconditions

- The user has authorization to analyze the Mach-O, framework, dylib, dSYM, or IDB.
- IDA Pro is installed locally or reachable in the user's analysis environment.
- A compatible `ida-pro-mcp` command is installed, such as `mrexodia/ida-pro-mcp`.
- If using another compatible implementation such as a `blacktop/ida-mcp-rs`-style command, update `.mcp.json` to point at that command or provide an `ida-pro-mcp` wrapper in `PATH`.
- The plugin root `.mcp.json` defines a server named `ida`.

## Connectivity

1. Run `bin/ida-pro-mcp-check`.
2. Start or connect IDA MCP according to the selected MCP server implementation.
3. Open the target Mach-O or IDB in IDA.
4. Use the MCP status or metadata tool to confirm the loaded input path, processor, bitness, image base, and analysis status.

If MCP is unavailable, say so clearly and continue with non-IDA static analysis if that still satisfies part of the task.

## Analysis Sequence

### Inventory

- Get database metadata.
- List functions and record names, start addresses, and sizes.
- List imports and exports.
- List strings.
- Identify Objective-C names, selectors, protocols, and Swift-like symbols.

### Keyword Search

Search symbols and strings for:

- `URLSession`
- `NSURLRequest`
- `Alamofire`
- `AFNetworking`
- `Apollo`
- `GraphQL`
- `WebSocket`
- `token`
- `authorization`
- `signature`
- `hmac`
- `nonce`
- `timestamp`

Treat hits as evidence requiring context. Do not infer exploitation or authentication behavior from a keyword alone.

### Endpoint Xrefs

For each URL, domain, REST-like path, GraphQL clue, or WebSocket clue:

- Locate the string address.
- List direct xrefs to that address.
- Map xref addresses to containing functions.
- Inspect nearby instructions or decompiled pseudocode.
- Record caller and callee functions.

### Caller/Callee Tracing

For each function referencing endpoint evidence:

- List callers to identify entry points or feature flows.
- List callees to identify request builders, signing helpers, serialization, or transport methods.
- Decompile only narrow functions needed for evidence.
- Prefer factual names and addresses over speculative labels.

## IDAPython Template

The plugin includes:

```text
scripts/ida_export_template.py
```

Run it from IDA or via an MCP script execution feature if supported. It exports:

- `ida-network-evidence.json`
- `ida-findings.md`
- `ida-call-flow.md`

Set output with:

```bash
export IDA_IOS_OUT=/path/to/ios_analysis_out/ida
```

or pass the output directory as the first IDAPython argument.

## Expected Report Files

### ida-network-evidence.json

Structured evidence containing functions, imports, exports, Objective-C selector clues, network keyword hits, endpoint string xrefs, and caller/callee summaries.

### ida-findings.md

Human-readable findings summary with counts and selected network evidence.

### ida-call-flow.md

Caller/callee summaries around functions that reference endpoint or network-related strings.

## Boundaries

- Do not bypass FairPlay or app encryption.
- Do not bypass certificate pinning.
- Do not extract or use account tokens.
- Do not call or probe discovered hosts.
- If IDA shows encrypted or incomplete code, request an authorized debug, enterprise, decrypted, or source-derived build.
