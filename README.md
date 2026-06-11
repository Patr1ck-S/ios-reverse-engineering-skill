# ios-reverse-engineering-skill

面向 Claude Code 的 iOS 授权静态逆向分析 Skill。

该 Skill 用于在授权场景下分析 IPA、`.app`、Mach-O、`.framework`、`.dylib`、`.dSYM` 等 iOS 产物，并输出结构化报告。基础分析不依赖 IDA Pro；IDA Pro MCP 只是可选增强能力，没有安装 IDA 或 `ida-pro-mcp` 时，基础静态分析仍然可以正常运行。

## 功能概览

- 解包 IPA，并识别 `.app` 路径。
- 提取 `Info.plist`、Bundle ID、可执行文件名、版本信息。
- 提取 entitlements、URL schemes、associated domains。
- 枚举 embedded frameworks、dylibs、app extensions。
- 分析 Mach-O 架构、load commands、linked libraries、symbols、strings。
- 扫描 Objective-C 类名、selector、Swift 符号和常见框架线索。
- 提取 hardcoded URLs、domains、REST path、GraphQL、WebSocket、REST client 线索。
- 生成 `analysis-report.md` 和 `endpoints.json`。
- 可选接入 IDA Pro MCP，对 Mach-O 或 IDB 做函数、字符串、xref、caller/callee 和网络证据深度分析。

## 安全边界

本插件只用于授权分析。

不会实现或鼓励以下行为：

- 绕过 FairPlay DRM 或应用商店加密。
- 盗版解密或规避法律限制。
- 窃取账号、密码、token、cookie、session 等凭证。
- 越权访问、攻击、探测、重放或 fuzz 真实服务。
- 绕过证书绑定、证书校验或其他运行时防护。

如果二进制疑似加密，插件只会报告分析限制，并提示使用授权的 debug、enterprise、decrypted build 或源码产物继续分析。

## 安装方式

从远程 marketplace 添加并安装：

```text
/plugin marketplace add Patr1ck-S/ios-reverse-engineering-skill
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
/reload-plugins
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa
```

本仓库的 marketplace manifest name 是 `patr1ck-iosrev-skills`。如果你的 Claude Code 按 `.claude-plugin/marketplace.json` 中的名称解析 marketplace，可以使用：

```text
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
```

## 本地测试

在本仓库父目录执行：

```text
/plugin marketplace add ./ios-reverse-engineering-skill
/plugin install ios-reverse-engineering@patr1ck-iosrev-skills
/reload-plugins
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa
```

## 基础分析命令

分析 IPA、`.app`、Mach-O、framework、dylib 或 dSYM：

```text
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa
```

指定输出目录：

```text
/ios-reverse-engineering:ios-reverse-engineering ./target.ipa ./ios_analysis_out
```

默认输出目录是：

```text
ios_analysis_out
```

主要输出文件：

```text
ios_analysis_out/analysis-report.md
ios_analysis_out/endpoints.json
ios_analysis_out/fingerprint/
ios_analysis_out/macho/
ios_analysis_out/class-scan/
```

## 可选 IDA Pro MCP 增强

插件根目录包含可选 MCP 配置：

```text
plugins/ios-reverse-engineering/.mcp.json
```

其中默认 MCP server 名称为 `ida`，启动命令为：

```text
ida-pro-mcp
```

推荐安装兼容的 IDA MCP 实现：

- `mrexodia/ida-pro-mcp`
- 如果使用兼容 `blacktop/ida-mcp-rs` 风格的实现，请修改 `.mcp.json` 指向对应命令，或在 `PATH` 中提供一个 `ida-pro-mcp` wrapper。

检查本机环境：

```bash
plugins/ios-reverse-engineering/bin/ida-pro-mcp-check
```

安装并启动兼容 IDA MCP server 后，可运行：

```text
/ios-reverse-engineering:ida-ios-analyze ./target-macho-or.idb ios_analysis_out/ida
```

IDA 增强分析预期输出：

```text
ios_analysis_out/ida/ida-findings.md
ios_analysis_out/ida/ida-call-flow.md
ios_analysis_out/ida/ida-network-evidence.json
```

## 直接运行脚本

基础静态分析脚本：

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

可选 IDA 模板：

```bash
cd plugins/ios-reverse-engineering
bin/ida-pro-mcp-check
export IDA_IOS_OUT="$PWD/ios_analysis_out/ida"
# 在 IDA Pro 中针对授权 Mach-O 或 IDB 运行 scripts/ida_export_template.py
```

## 目录结构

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
