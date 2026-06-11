# iOS Analysis Checklist

Use this checklist for authorized static iOS application analysis.

## Scope

- Confirm the artifact is authorized for analysis.
- Record input type: IPA, `.app`, Mach-O, framework, dylib, or dSYM.
- Preserve the original input and write all derived output under the selected analysis directory.
- Do not run discovered endpoints or attempt service access.

## Bundle Metadata

- Extract `Info.plist` in text and JSON form.
- Record bundle identifier, display name, executable name, short version, build version, minimum OS, supported platforms, and device families.
- Extract URL schemes from `CFBundleURLTypes`.
- Extract associated domains from entitlements and `Info.plist` references.
- List app extensions from `PlugIns/*.appex`.
- List embedded frameworks and dylibs from `Frameworks/`.

## Entitlements

Inspect entitlements for:

- Associated domains.
- App groups.
- Keychain access groups.
- Push notifications.
- iCloud containers.
- Network extension capabilities.
- App sandbox and hardened runtime flags where present.

## Binary Inventory

- Identify the main executable from `CFBundleExecutable`.
- Add embedded framework binaries and dylibs to the candidate list.
- For dSYM input, list DWARF files under `Contents/Resources/DWARF`.
- Capture `file`, `lipo -info`, `otool -hv`, `otool -l`, `otool -L`, `nm`, and `strings` output.

## Limitation Handling

- If `LC_ENCRYPTION_INFO` or `LC_ENCRYPTION_INFO_64` has nonzero `cryptid`, report that static symbol and string analysis may be incomplete.
- Do not recommend DRM bypass.
- Ask for an authorized debug, enterprise, decrypted, or source-derived build if deeper analysis is needed.

## Report Sections

- Scope and safety boundary.
- Input and bundle summary.
- Entitlements summary.
- Embedded components.
- Mach-O architecture and linked libraries.
- Objective-C and Swift traces.
- API and network clues.
- Limitations and recommended authorized follow-up.
