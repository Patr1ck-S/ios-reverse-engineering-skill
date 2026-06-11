#!/usr/bin/env python3
"""
IDAPython export template for authorized iOS Mach-O analysis.

Run inside IDA Pro after loading an authorized Mach-O or IDB. It exports
functions, imports, exports, strings, Objective-C selector clues, xrefs, and
network-related evidence into:

  ida-network-evidence.json
  ida-findings.md
  ida-call-flow.md

Set IDA_IOS_OUT or pass an output directory as the first IDAPython argument.
"""

import json
import os
import re
from pathlib import Path

import ida_bytes
import ida_funcs
import ida_name
import ida_nalt
import idaapi
import idautils
import idc


NETWORK_KEYWORDS = [
    "URLSession",
    "NSURLSession",
    "NSURLRequest",
    "NSMutableURLRequest",
    "Alamofire",
    "AFNetworking",
    "Apollo",
    "GraphQL",
    "graphql",
    "WebSocket",
    "websocket",
    "SocketRocket",
    "Starscream",
    "token",
    "authorization",
    "Authorization",
    "signature",
    "hmac",
    "HMAC",
    "nonce",
    "timestamp",
]

URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>`\\)\]}]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|cn|co|app|dev|ai|cloud|tech|me|tv|cc|xyz|top|info|biz)"
    r"(?::\d{2,5})?\b",
    re.IGNORECASE,
)
PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])/(?:api|v\d+|graphql|oauth|auth|login|user|users|profile|search|feed|config|upload|ws|socket)"
    r"[A-Za-z0-9._~/%?=&:+,@-]{0,180}",
    re.IGNORECASE,
)
OBJC_SELECTOR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(:[A-Za-z_][A-Za-z0-9_]*:*)+$")


def get_argv_outdir():
    env_out = os.environ.get("IDA_IOS_OUT")
    if env_out:
        return Path(env_out).expanduser().resolve()

    argv = getattr(idc, "ARGV", []) or []
    if len(argv) > 1 and argv[1]:
        return Path(argv[1]).expanduser().resolve()

    idb = idc.get_idb_path()
    if idb:
        return Path(idb).resolve().parent / "ida_ios_out"

    return Path.cwd() / "ida_ios_out"


def safe_name(ea):
    name = idc.get_name(ea, idc.GN_VISIBLE)
    if not name:
        name = idc.get_func_name(ea)
    return name or "sub_%x" % ea


def decode_string(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "ignore")
    return str(value)


def collect_functions():
    rows = []
    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if not func:
            continue
        rows.append(
            {
                "ea": "0x%x" % ea,
                "name": safe_name(ea),
                "start_ea": "0x%x" % func.start_ea,
                "end_ea": "0x%x" % func.end_ea,
                "size": int(func.end_ea - func.start_ea),
            }
        )
    return rows


def collect_imports():
    rows = []

    def callback(ea, name, ordinal):
        rows.append(
            {
                "module": current_module[0],
                "ea": "0x%x" % ea if ea != idaapi.BADADDR else None,
                "name": name or "",
                "ordinal": ordinal,
            }
        )
        return True

    qty = ida_nalt.get_import_module_qty()
    for i in range(qty):
        current_module = [ida_nalt.get_import_module_name(i) or "module_%d" % i]
        ida_nalt.enum_import_names(i, callback)
    return rows


def collect_exports():
    rows = []
    for index, ordinal, ea, name in idautils.Entries():
        rows.append(
            {
                "index": index,
                "ordinal": ordinal,
                "ea": "0x%x" % ea,
                "name": name or safe_name(ea),
            }
        )
    return rows


def collect_strings():
    rows = []
    strings = idautils.Strings(default_setup=True)
    for item in strings:
        text = decode_string(str(item))
        if not text:
            continue
        rows.append({"ea": "0x%x" % item.ea, "text": text})
    return rows


def collect_objc_selectors(strings, names):
    selectors = {}
    for row in strings:
        text = row["text"].strip()
        if OBJC_SELECTOR_RE.match(text):
            selectors[text] = {"value": text, "source": "string", "ea": row["ea"]}
    for ea, name in names:
        if "objc_msgSend" in name or "_OBJC_" in name or "selector" in name.lower():
            selectors[name] = {"value": name, "source": "symbol", "ea": "0x%x" % ea}
    return sorted(selectors.values(), key=lambda row: row["value"].lower())


def collect_names():
    rows = []
    for ea, name in idautils.Names():
        rows.append((ea, name))
    return rows


def get_string_xrefs(ea):
    refs = []
    for ref in idautils.XrefsTo(ea, 0):
        frm = ref.frm
        func = ida_funcs.get_func(frm)
        refs.append(
            {
                "from": "0x%x" % frm,
                "function_ea": "0x%x" % func.start_ea if func else None,
                "function": safe_name(func.start_ea) if func else None,
                "disasm": idc.GetDisasm(frm),
            }
        )
    return refs


def keyword_hits(text):
    low = text.lower()
    return [kw for kw in NETWORK_KEYWORDS if kw.lower() in low]


def classify_endpoint(text):
    kinds = []
    if URL_RE.search(text):
        kinds.append("url")
    if DOMAIN_RE.search(text):
        kinds.append("domain")
    if PATH_RE.search(text):
        kinds.append("path")
    if "graphql" in text.lower() or "__typename" in text:
        kinds.append("graphql")
    if "websocket" in text.lower() or text.lower().startswith(("ws://", "wss://")):
        kinds.append("websocket")
    return kinds


def collect_network_evidence(strings, imports, exports, names):
    evidence = []

    for row in strings:
        text = row["text"]
        kinds = classify_endpoint(text)
        hits = keyword_hits(text)
        if not kinds and not hits:
            continue
        ea_int = int(row["ea"], 16)
        evidence.append(
            {
                "kind": sorted(set(kinds or ["keyword"])),
                "value": text[:500],
                "ea": row["ea"],
                "keyword_hits": hits,
                "xrefs": get_string_xrefs(ea_int),
            }
        )

    symbol_sources = []
    for row in imports:
        symbol_sources.append(("import", row.get("ea"), row.get("name", ""), row.get("module", "")))
    for row in exports:
        symbol_sources.append(("export", row.get("ea"), row.get("name", ""), ""))
    for ea, name in names:
        symbol_sources.append(("symbol", "0x%x" % ea, name, ""))

    seen = set()
    for source, ea, name, module in symbol_sources:
        haystack = " ".join([str(name or ""), str(module or "")])
        hits = keyword_hits(haystack)
        if not hits:
            continue
        key = (source, ea, name, module)
        if key in seen:
            continue
        seen.add(key)
        evidence.append(
            {
                "kind": ["symbol_keyword"],
                "source": source,
                "ea": ea,
                "value": name,
                "module": module,
                "keyword_hits": hits,
                "xrefs": [],
            }
        )

    return evidence


def function_call_summary(func_ea, max_items=40):
    func = ida_funcs.get_func(func_ea)
    if not func:
        return {"function": safe_name(func_ea), "ea": "0x%x" % func_ea, "callers": [], "callees": []}

    callers = []
    for ref in idautils.XrefsTo(func.start_ea, 0):
        caller_func = ida_funcs.get_func(ref.frm)
        if caller_func:
            callers.append({"ea": "0x%x" % caller_func.start_ea, "name": safe_name(caller_func.start_ea)})

    callees = []
    for head in idautils.Heads(func.start_ea, func.end_ea):
        if not ida_bytes.is_code(ida_bytes.get_flags(head)):
            continue
        for ref in idautils.XrefsFrom(head, 0):
            callee_func = ida_funcs.get_func(ref.to)
            if callee_func and callee_func.start_ea != func.start_ea:
                callees.append({"ea": "0x%x" % callee_func.start_ea, "name": safe_name(callee_func.start_ea)})

    def dedupe(rows):
        out = []
        seen = set()
        for row in rows:
            key = (row["ea"], row["name"])
            if key in seen:
                continue
            seen.add(key)
            out.append(row)
            if len(out) >= max_items:
                break
        return out

    return {
        "function": safe_name(func.start_ea),
        "ea": "0x%x" % func.start_ea,
        "callers": dedupe(callers),
        "callees": dedupe(callees),
    }


def collect_call_flows(evidence):
    flows = {}
    for item in evidence:
        for ref in item.get("xrefs", []):
            func_ea = ref.get("function_ea")
            if not func_ea:
                continue
            ea_int = int(func_ea, 16)
            flows[func_ea] = function_call_summary(ea_int)
    return [flows[key] for key in sorted(flows)]


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True))


def write_markdown(outdir, functions, imports, exports, strings, selectors, evidence):
    lines = [
        "# IDA Assisted iOS Findings",
        "",
        "> Authorized static IDA analysis only. Do not call discovered services or use credentials.",
        "",
        "## Input",
        "",
        "- IDB: `%s`" % idc.get_idb_path(),
        "- Input file: `%s`" % ida_nalt.get_input_file_path(),
        "- Image base: `0x%x`" % idaapi.get_imagebase(),
        "",
        "## Counts",
        "",
        "- Functions: `%d`" % len(functions),
        "- Imports: `%d`" % len(imports),
        "- Exports: `%d`" % len(exports),
        "- Strings: `%d`" % len(strings),
        "- Objective-C selector clues: `%d`" % len(selectors),
        "- Network evidence items: `%d`" % len(evidence),
        "",
        "## Network Evidence",
        "",
    ]

    for item in evidence[:80]:
        refs = item.get("xrefs", [])
        lines.append("- `%s` at `%s` kinds=%s keywords=%s xrefs=%d" % (
            item.get("value", ""),
            item.get("ea") or item.get("source", ""),
            ",".join(item.get("kind", [])),
            ",".join(item.get("keyword_hits", [])),
            len(refs),
        ))

    if len(evidence) > 80:
        lines.append("- ... %d additional items omitted from markdown summary." % (len(evidence) - 80))

    lines += ["", "## Objective-C Selector Clues", ""]
    for item in selectors[:80]:
        lines.append("- `%s` `%s` `%s`" % (item["value"], item["source"], item["ea"]))

    (outdir / "ida-findings.md").write_text("\n".join(lines).rstrip() + "\n")


def write_call_flow_markdown(outdir, flows):
    lines = [
        "# IDA Network Call Flow",
        "",
        "> Caller/callee summary around functions that reference endpoint or network-related strings.",
        "",
    ]
    if not flows:
        lines.append("No endpoint string xrefs produced call-flow evidence.")
    for flow in flows:
        lines += [
            "## %s `%s`" % (flow["function"], flow["ea"]),
            "",
            "### Callers",
            "",
        ]
        lines += ["- `%s` `%s`" % (row["name"], row["ea"]) for row in flow["callers"]] or ["- None found."]
        lines += ["", "### Callees", ""]
        lines += ["- `%s` `%s`" % (row["name"], row["ea"]) for row in flow["callees"]] or ["- None found."]
        lines.append("")
    (outdir / "ida-call-flow.md").write_text("\n".join(lines).rstrip() + "\n")


def main():
    outdir = get_argv_outdir()
    outdir.mkdir(parents=True, exist_ok=True)

    idaapi.auto_wait()

    functions = collect_functions()
    imports = collect_imports()
    exports = collect_exports()
    strings = collect_strings()
    names = collect_names()
    selectors = collect_objc_selectors(strings, names)
    evidence = collect_network_evidence(strings, imports, exports, names)
    flows = collect_call_flows(evidence)

    write_json(
        outdir / "ida-network-evidence.json",
        {
            "input_file": ida_nalt.get_input_file_path(),
            "idb_path": idc.get_idb_path(),
            "image_base": "0x%x" % idaapi.get_imagebase(),
            "counts": {
                "functions": len(functions),
                "imports": len(imports),
                "exports": len(exports),
                "strings": len(strings),
                "objc_selector_clues": len(selectors),
                "network_evidence": len(evidence),
                "call_flow_functions": len(flows),
            },
            "network_keywords": NETWORK_KEYWORDS,
            "functions": functions,
            "imports": imports,
            "exports": exports,
            "objc_selector_clues": selectors,
            "network_evidence": evidence,
            "call_flows": flows,
        },
    )
    write_markdown(outdir, functions, imports, exports, strings, selectors, evidence)
    write_call_flow_markdown(outdir, flows)

    print("IDA iOS export complete: %s" % outdir)


if __name__ == "__main__":
    main()
