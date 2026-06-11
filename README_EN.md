# ios-reverse-engineering-skill

Claude Code plugin repository for authorized iOS static reverse engineering.

The plugin analyzes IPA, `.app`, Mach-O, `.framework`, `.dylib`, and `.dSYM` artifacts. It extracts `Info.plist`, entitlements, Mach-O architectures, load commands, linked libraries, symbols, strings, Objective-C and Swift traces, embedded frameworks, URL schemes, associated domains, hardcoded URLs, domains, API paths, GraphQL hints, WebSocket hints, REST clues, and a structured Markdown report.

IDA Pro MCP support is optional. The base static analysis workflow does not require IDA and continues to run when IDA, IDB files, or `ida-pro-mcp` are unavailable.

## Safety Boundary

Use this plugin only for authorized analysis. It does not implement or encourage FairPlay DRM bypass, piracy-oriented decryption, credential theft, unauthorized access, attacks against real services, certificate-pinning bypass, or evasion of legal restrictions.

If a binary appears encrypted, the workflow reports the limitation and asks for an authorized debug, enterprise, decrypted, or source-derived build artifact.

## Install From Marketplace

```text
/plugin marketplace add Patr1ck-S/ios-reverse-engineering-skill
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
/reload-plugins
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa
```

The marketplace manifest name in this repository is `patr1ck-iosrev-skills`. If your Claude Code install resolves marketplace names strictly from `.claude-plugin/marketplace.json`, install with:

```text
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
```

## Local Test

From the parent directory of this repository:

```text
/plugin marketplace add ./ios-reverse-engineering-skill
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
/reload-plugins
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa
```

## Optional IDA MCP Enhancement

This plugin includes an optional `.mcp.json` in the plugin root:

```text
plugins/ios-reverse-engineering/.mcp.json
```

It defines a default MCP server named `ida` using the command:

```text
ida-pro-mcp
```

Recommended MCP implementations:

- `mrexodia/ida-pro-mcp`
- For a compatible `blacktop/ida-mcp-rs`-style setup, update `.mcp.json` to use that command or provide an `ida-pro-mcp` wrapper in `PATH`.

Check local availability:

```bash
plugins/ios-reverse-engineering/bin/ida-pro-mcp-check
```

Run the optional IDA-assisted command after installing and starting a compatible IDA MCP server:

```text
/ios-reverse-engineering:ida-ios-analyze ./target-macho-or.idb ios_analysis_out/ida
```

Expected optional outputs:

```text
ios_analysis_out/ida/ida-findings.md
ios_analysis_out/ida/ida-call-flow.md
ios_analysis_out/ida/ida-network-evidence.json
```

## Output

The default output directory is:

```text
ios_analysis_out
```

Primary outputs:

```text
ios_analysis_out/analysis-report.md
ios_analysis_out/endpoints.json
ios_analysis_out/fingerprint/
ios_analysis_out/macho/
ios_analysis_out/class-scan/
```

## Direct Script Usage

```bash
cd plugins/ios-reverse-engineering/skills/ios-reverse-engineering
scripts/check_deps.sh
scripts/ios_unpack.sh ./target.ipa ios_analysis_out
scripts/ios_fingerprint.sh ./target.ipa ios_analysis_out
scripts/ios_macho_analyze.sh ./target.ipa ios_analysis_out
scripts/ios_class_scan.sh ios_analysis_out
scripts/ios_api_scan.py ios_analysis_out
scripts/ios_report.py ios_analysis_out
```

Optional IDA template:

```bash
cd plugins/ios-reverse-engineering
bin/ida-pro-mcp-check
export IDA_IOS_OUT="$PWD/ios_analysis_out/ida"
# Run scripts/ida_export_template.py inside IDA Pro against an authorized Mach-O or IDB.
```

## Directory Structure

```text
ios-reverse-engineering-skill/
├── .claude-plugin/
│   └── marketplace.json
├── plugins/
│   └── ios-reverse-engineering/
│       ├── .claude-plugin/
│       │   └── plugin.json
│       ├── .mcp.json
│       ├── bin/
│       │   ├── ida-mcp-check
│       │   └── ida-pro-mcp-check
│       ├── commands/
│       │   ├── ida-ios-analyze.md
│       │   └── ios-decompile.md
│       ├── scripts/
│       │   └── ida_export_template.py
│       └── skills/
│           ├── ida-assisted-ios-analysis/
│           │   ├── SKILL.md
│           │   └── references/
│           │       └── ida-mcp-workflow.md
│           └── ios-reverse-engineering/
│               ├── SKILL.md
│               ├── references/
│               │   ├── api-extraction-patterns.md
│               │   ├── ios-analysis-checklist.md
│               │   └── macho-notes.md
│               └── scripts/
│                   ├── check_deps.sh
│                   ├── ios_api_scan.py
│                   ├── ios_class_scan.sh
│                   ├── ios_fingerprint.sh
│                   ├── ios_macho_analyze.sh
│                   ├── ios_report.py
│                   └── ios_unpack.sh
├── LICENSE
├── README.md
└── README_EN.md
```
