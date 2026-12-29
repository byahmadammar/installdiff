<a id="installdiff"></a>

<p align="center">
  <img src="assets/banner.svg" alt="InstallDiff — Audit Windows installers with clean diffs and undo .reg" width="100%" />
</p>

<p align="center">
  <strong>Snapshot Windows system state before and after any installer — render Aegis Native terminal, Markdown, and offline Zero-JS HTML diff reports, and export lossless undo <code>.reg</code> rollback scripts.</strong><br/>
  <strong>التقط حالة نظام Windows قبل وبعد أي ملف تثبيت — واحصل على تقارير فروقات واضحة في الطرفية أو Markdown أو HTML بدون JavaScript، مع ملف تراجع <code>.reg</code> جاهز للاستعادة.</strong>
</p>

<p align="center">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.86%2B-DEA584?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.86+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="License: MIT" /></a>
  <a href="https://github.com/byahmadammar/installdiff/actions"><img src="https://img.shields.io/github/actions/workflow/status/byahmadammar/installdiff/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI Status" /></a>
  <a href="#installation--building"><img src="https://img.shields.io/badge/Windows-x64_Native-0EA5E9?style=for-the-badge" alt="Windows x64 Native" /></a>
  <a href="#development--verification"><img src="https://img.shields.io/badge/Clippy-0_warnings-10B981?style=for-the-badge" alt="Clippy 0 warnings" /></a>
</p>

<p align="center">
  <strong>Language / اللغة:</strong> <a href="#why-installdiff">English</a> · <a href="#installdiff-العربية">العربية</a>
</p>

---

## Why InstallDiff?

Windows installers frequently scatter changes across Uninstall entries, background services, scheduled tasks, startup hooks, registry subtrees, persistent `PATH`/environment variables, the `hosts` file, and `Program Files`/`AppData` folders. **InstallDiff** gives developers, system administrators, and security reviewers a crisp before/after audit trail — rendered as an aligned terminal report, structured GitHub-Flavored Markdown, machine-readable JSON, or a standalone Zero-JavaScript HTML audit page — plus a ready-to-review registry rollback script in a single command.

---

## Report Showcase (`text` · `html` · `markdown` · `json`)

### Aegis Native Terminal Report (`--format text`)

Aligned `Added / Modified / Removed / Total` tabular domain summary, hairline section dividers, and restrained semantic accents that automatically drop ANSI sequences when piped, redirected, or invoked with `--no-color`, `NO_COLOR`, or `TERM=dumb`:

<p align="center">
  <img src="docs/screenshots/installdiff-cli.png" alt="InstallDiff Aegis Native Terminal Report" width="760" />
</p>

### Offline Zero-JS Strict-CSP HTML Report (`--format html`)

Self-contained single-file audit report with a pure-CSS **Auto / Light / Dark** theme switcher, pure-CSS **All / Added / Modified / Removed** change filters and domain jump links, tabular numerals, clean `@media print` stylesheet, zero external CDNs or network fonts, zero `<script>` tags, and an embedded strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`):

<table>
  <tr>
    <th width="50%">Aegis Native Light</th>
    <th width="50%">Aegis Native Dark</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/installdiff-html-light.png" alt="InstallDiff Zero-JS HTML Report (Light)" width="100%" /></td>
    <td><img src="docs/screenshots/installdiff-html-dark.png" alt="InstallDiff Zero-JS HTML Report (Dark)" width="100%" /></td>
  </tr>
</table>

---

## What InstallDiff Snapshots

| # | Scope (`--only`/`--skip`) | Windows Sources Inspected | Noise Controls |
| - | --- | --- | --- |
| 1 | `programs` | `HKLM`/`HKCU` 64-bit & 32-bit (`WOW6432Node`) `Uninstall` keys | Skips empty placeholder keys and `SystemComponent=1` (opt-in via `--include-system-components`) |
| 2 | `services` | `HKLM\SYSTEM\CurrentControlSet\Services` + live Win32 SCM status enrichment | Diffs structural config (`ImagePath`, `Start`, `Type`, `ObjectName`, `Description`, `ServiceDll`, `FailureCommand`); ignores transient `Running`/`Stopped` ticks by default (`--include-service-state` to include) |
| 3 | `tasks` | Locale-independent `schtasks.exe /Query /XML ONE` with `%SystemRoot%\System32\Tasks` XML fallback | Parses triggers, principals, run level, enabled state, `Exec` and `ComHandler` actions across any Windows display language |
| 4 | `startup` | `Run`, `RunOnce`, and `Policies\Explorer\Run` (`HKLM`/`HKCU` 64/32) + User & Common Startup folders | Ignores `desktop.ini` |
| 5 | `registry` | Curated high-signal subtrees across `HKLM` & `HKCU` + unlimited custom `--reg-path HIVE\Subkey[@DEPTH]` across `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC` | Bounded recursion depth; skips noisy OS caches (`MuiCache`, `BagMRU`, `UserAssist`, `RecentDocs`, `CloudStore`) |
| 6 | `env` | Persistent Machine (`HKLM\...\Session Manager\Environment`) and User (`HKCU\Environment`) registry keys | Semantic `PATH` diffing (exact entries added/removed, case- and trailing-slash-normalized) rather than unreadable raw string dumps |
| 7 | `hosts` | `%SystemRoot%\System32\drivers\etc\hosts` (overridable via `--hosts-path`) | Tracks semantic hostname/IP additions, removals, and repoints plus SHA-256 & raw line changes |
| 8 | `folders` | Top-level entries in `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Roaming`, `AppData\Local`, `AppData\LocalLow` + custom `--dir` paths | Ignores noisy directory mtime ticks by default (`--include-folder-mtimes` to include) |

---

## Installation & Building

### Install via Scoop (Windows — Recommended)

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/installdiff
```

### Prebuilt GitHub Releases

Download signed-provenance Windows (`x86_64-pc-windows-msvc.zip`) or Linux (`x86_64-unknown-linux-gnu.tar.gz`) archives — complete with `.sha256` sidecars, `SHA256SUMS.txt`, CycloneDX 1.5 SBOM, and GitHub SLSA Build Provenance attestations — from [GitHub Releases](https://github.com/byahmadammar/installdiff/releases).

### Build natively from source (Rust 1.86+, Edition 2024)

```powershell
git clone https://github.com/byahmadammar/installdiff.git
cd installdiff
cargo build --release --locked
# Binary is at: target\release\installdiff.exe
```

Or install directly onto your `PATH`:

```powershell
cargo install --path . --locked
```

### Cross-check / build for Windows from Linux or macOS

```bash
rustup target add x86_64-pc-windows-gnu
cargo check --target x86_64-pc-windows-gnu --locked
```

> **Note:** Live system snapshotting (`watch`, `snapshot`) runs natively on Windows. Offline analysis commands (`diff`, `export-undo` / `export-reg`, `inspect`) run on **Windows, Linux, and macOS**, so you can capture snapshots inside a Windows VM or Sandbox and analyze reports or export `.reg` rollback scripts on any workstation.

---

## Quick Start

> **Unified Output Shorthand (`-o` / `--out`):** Every artifact-producing subcommand accepts `-o` and `--out` (`watch` for `--out-dir`, `snapshot` for `--output`, `diff` for `--report`, and `export-undo` / `export-reg` for `--output`). `--no-save` on `watch` strictly conflicts with `-o`/`--out`/`--out-dir`, `--report`, and `--undo-reg` so accidental flag combinations fail fast instead of silently discarding paths.

### 1. Watch an installer end-to-end (`watch -- <installer>`)

```powershell
# Basic run: prints Aegis Native diff report to stdout AND writes a timestamped bundle under .\installdiff-runs\
# containing before.json, after.json, diff.json, report.txt, and undo.reg
installdiff watch -- .\MyAppSetup.exe /S
```

```powershell
# MSI installer with explicit output directory (-o / --out / --out-dir) and Zero-JS HTML report
installdiff watch --format html -o .\audit-myapp -- msiexec.exe /i .\MyApp.msi /qn
```

```powershell
# Self-elevating or bootstrapper installers that spawn a child process and return early:
# Wait for Enter before capturing the AFTER snapshot (or use --wait-after 10)
installdiff watch --pause --undo-reg .\rollback.reg --report .\report.md --format markdown -- .\Bootstrapper.exe
```

```powershell
# Add custom registry subtrees (with optional @DEPTH), extra folders, and redacted artifacts
installdiff watch `
  --reg-path "HKCU\SOFTWARE\MyVendor@6" `
  --reg-path "HKLM\SOFTWARE\MyVendor@6" `
  --dir "C:\Tools" `
  --redact `
  --out .\audit-custom `
  -- .\Setup.exe
```

```powershell
# Limit scopes or print to stdout only without writing files
installdiff watch --only programs,services,registry,env --no-save -- .\Setup.exe
```

### 2. Two-step manual workflow (great for manual installs or reboots)

```powershell
# 1. Capture BEFORE snapshot
installdiff snapshot -o before.json --label "clean-vm"

# 2. Run installer manually (reboot if needed)

# 3. Capture AFTER snapshot
installdiff snapshot --out after.json --label "after-myapp"

# 4. Diff snapshots, save Zero-JS HTML or GFM Markdown report (-o / --out / --report), and export undo .reg
installdiff diff before.json after.json --format html -o report.html --undo-reg undo.reg
installdiff diff before.json after.json --format markdown --out report.md --redact
```

### 3. Standalone undo `.reg` export (`export-undo` / `export-reg`) & redacted snapshot inspection

```powershell
# Export undo .reg from two snapshots or a saved diff.json (`export-reg` is a built-in alias for `export-undo`)
installdiff export-undo --before before.json --after after.json -o undo.reg
installdiff export-reg --diff diff.json --out undo_utf8.reg --reg-encoding utf8 --no-comments

# Inspect summary counts of any saved snapshot (pass --redact to scrub hostnames & user profile paths)
installdiff inspect before.json
installdiff inspect before.json --redact --no-color
```

---

## Sample Output

### Diff Report (`text` format)

```text
InstallDiff Report  v1.1.0
────────────────────────────────────────────────────────────────────────────
  Host     : WIN11-LAB-04 (windows/x86_64)
  Before   : 2026-12-29T14:58:12+00:00
  After    : 2026-12-29T14:58:18+00:00

SUMMARY
────────────────────────────────────────────────────────────────────────────
  Domain                      Added   Modified   Removed     Total
  ────────────────────────────────────────────────────────────────
  Installed Programs              1          1         1         3
  Windows Services                1          1         0         2
  Scheduled Tasks                 1          1         0         2
  Startup Entries                 1          1         0         2
  Registry (keys/vals)            1          3         1         5
  Environment & PATH              2          1         1         4
  Hosts File                      1          1         0         2
  Top-Level Folders               1          0         1         2
  ────────────────────────────────────────────────────────────────
  Total Changes                   9          9         4        22

INSTALLED PROGRAMS  (3)
────────────────────────────────────────────────────────────────────────────
  +  Acme Suite (3.8.2)  Acme Corp · HKLM64
     path       C:\Program Files\Acme Suite
  -  Legacy Tool (1.4.0)  OldSoft LLC · HKLM64
     path       C:\Program Files\LegacyTool
  ~  Shared Runtime  HKLM64
     version    2.0.1 -> 2.4.0
```

### Exported Undo `.reg` (`Windows Registry Editor Version 5.00`)

```reg
Windows Registry Editor Version 5.00

; Generated by InstallDiff v1.1.0
; Installer command: .\AcmeSetup.exe /S
; WARNING: Review this file carefully before importing with regedit.exe or `reg import`.
; Undo summary: 1 key(s) to delete, 0 key(s) to recreate, 1 value(s) to delete, 1 value(s) to restore

; === Remove registry keys added during installation ===
[-HKEY_LOCAL_MACHINE\SOFTWARE\AcmeSuite]

; === Revert value changes in existing registry keys ===
[HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"AcmeTray"=-
"Mode"=dword:00000001
```

#### Undo `.reg` Design & Safety Guarantees
- **Standard Windows v5.00 format**: CRLF line endings (`\r\n`) and `UTF-16LE` with BOM (`FF FE`) by default so non-ASCII paths and values (Arabic, CJK, accented characters) import cleanly in `regedit.exe` and `reg import`. Use `--reg-encoding utf8` for plain UTF-8 output in CI/text inspection.
- **Lossless type fidelity**: Handles `REG_SZ` (including automatic lossless `hex(1):` fallback for multiline or control-bearing strings), `REG_EXPAND_SZ` (`hex(2):`), `REG_MULTI_SZ` (`hex(7):`), `REG_DWORD` (`dword:`), `REG_QWORD` (`hex(b):`), `REG_BINARY` (`hex:`), `REG_DWORD_BIG_ENDIAN` (`hex(5):`), default `@=` values, and arbitrary `REG_*` types with `regedit`-compatible 80-column `,\` line continuations.
- **Protected Windows system-key guard**: Fail-closed path normalization (stripping invisible/BiDi format characters, collapsing slashes, and normalizing `HKLM`/`HKCU`/`HKCR`/`HKU`/`HKCC` aliases, `HKEY_USERS\<SID>`, and `ControlSet*` prefixes) refuses recursive `[-key]` deletion of hive roots, depth-1 OS roots, built-in `HKCR` class/extension containers (`CLSID`, `Applications`, `.exe`, `exefile`, etc.), and core Windows system keys — degrading safely to value-level cleanup and rejecting `[`/`]` header-injection or BiDi/control characters.
- **Minimal & ordered rollbacks**: Collapses redundant child deletions under added ancestor keys (`[-Parent]` deletes the full subtree) and orders recreated removed keys parent-before-child.

---

## Security, Sanitization & Privacy Hardening

- **100% Local & Read-Only Collection**: `InstallDiff` makes zero outbound network calls, collects zero telemetry, and never mutates registry keys, services, scheduled tasks, or system files during `snapshot`, `diff`, `inspect`, or `export-undo`/`export-reg`. Running from an elevated prompt (**Run as Administrator**) is recommended for full `HKLM` and Scheduled Tasks visibility; restricted keys log non-fatal collector warnings instead of aborting.
- **Display & Terminal Sanitization**: Every untrusted string rendered across terminal reports, Markdown, HTML, `inspect`, and CLI `stderr` error chains is stripped of Unicode BiDi Trojan-Source overrides/isolates, 7-bit and 8-bit C1 ANSI/OSC/DCS/APC escape sequences, and C0/C1 control bytes before preview truncation — while preserving Arabic, CJK, and emoji text and keeping raw `json` output lossless.
- **GFM / Markdown Breakout Hardening (`--format markdown`)**: Structured GitHub-Flavored Markdown tables escape cell pipes with `2k+1` backslash parity (so Windows paths with odd or even trailing backslashes like `C:\dir\|...` never split GFM table columns) and render empty or BiDi/ANSI-only strings with a non-backtick `_(empty)_` placeholder so CommonMark two-backtick code fences can never be broken open.
- **Deep Redaction & Outer-Quoted CLI Secret Scrubbing (`--redact`)**: Passing `--redact` to `watch`, `snapshot`, `diff`, or `inspect` scrubs hostnames, OS usernames in paths, task principals, `hosts` file paths, sensitive environment variables (including BiDi-obfuscated variable names) and registry keys, `Bearer`/`Basic` authorization headers, URL query secrets, space-separated CLI secret values after `=`/`:`, and outer-quoted multi-word `flag=value` installer arguments (such as `"--password=my super secret"`). Installer command comments inside `undo.reg` automatically scrub CLI password, token, and key flags even without `--redact`.

---

## Development & Verification

```bash
# Check formatting
cargo fmt --all -- --check

# Strict zero-warning Clippy (including pedantic lints)
cargo clippy --all-targets --locked -- -D warnings

# Run full unit, CLI, report, and security integration test suite
cargo test --all-targets --locked

# Verify native Windows Win32 API bindings from Linux/macOS
cargo clippy --target x86_64-pc-windows-gnu --all-targets --locked -- -D warnings
```

---

## License

MIT License — see [LICENSE](LICENSE).

---
---

<div dir="rtl" id="installdiff-العربية">

# InstallDiff (العربية)

**[English](#installdiff)** | **العربية**

> أداة سطر أوامر (CLI) سريعة ومكتوبة بلغة **Rust** لنظام **Windows**، تلتقط لقطة شاملة لحالة النظام قبل وبعد تشغيل أي ملف تثبيت (`watch -- <installer>`)، وتُنتج تقارير فروقات بتصميم **Aegis Native** للطرفية أو **Markdown** محصّن أو **HTML** تفاعلي بدون أي JavaScript، مع تصدير ملف تراجع قياسي بصيغة `.reg` محمي ضد حذف مفاتيح النظام الأساسية.

---

## لماذا InstallDiff؟

كثيرًا ما تقوم برامج التثبيت على Windows بإجراء تعديلات متفرقة في قائمة البرامج المثبتة، وخدمات النظام، والمهام المجدولة، وعناصر بدء التشغيل، ومفاتيح السجل (Registry)، ومتغيرات البيئة و`PATH`، وملف `hosts`، ومجلدات `Program Files` و`AppData`. تمنحك **InstallDiff** سجلاً دقيقًا وواضحًا لكل ما تغيّر على جهازك بأمر واحد، مع تقارير جاهزة للمراجعة والأرشفة وملف `.reg` آمن للتراجع عن تغييرات السجل.

---

## نماذج التقارير (`text` · `html` · `markdown` · `json`)

- **تقرير الطرفية Aegis Native (`--format text`)**: جدول ملخص متناسق للأعمدة (`Added / Modified / Removed / Total`) مع فواصل واضحة وألوان دلالية هادئة، يتعطّل فيه تلوين ANSI تلقائيًا عند التمرير عبر الأنابيب أو مع `--no-color` و`NO_COLOR` و`TERM=dumb`.
- **تقرير HTML المستقل بدون JavaScript (`--format html`)**: ملف HTML واحد يعمل 100% دون اتصال بالإنترنت ودون أي وسم `<script>` أو مكتبات خارجية، مزوّد بسياسة أمان محتوى صارمة (`Strict CSP`)، ومبدّل سمات **Auto / Light / Dark** وفلاتر تغييرات **All / Added / Modified / Removed** مبنية بالكامل عبر CSS، مع تنسيق طباعة نظيف (`@media print`).

---

## النطاقات الثمانية التي تراقبها الأداة

| # | النطاق (`--only`/`--skip`) | المصادر التي يتم فحصها في Windows | تقليل الضوضاء |
| - | --- | --- | --- |
| 1 | `programs` | مفاتيح `Uninstall` في `HKLM` و`HKCU` لنظامي 64-bit و32-bit (`WOW6432Node`) | تجاهل المفاتيح الفارغة ومكونات النظام المخفية `SystemComponent=1` افتراضيًا (يمكن تضمينها عبر `--include-system-components`) |
| 2 | `services` | `HKLM\SYSTEM\CurrentControlSet\Services` مع إثراء الحالة الحية من Service Control Manager | مقارنة الإعدادات البنيوية للخدمة (`ImagePath` و`ServiceDll` و`Start` وغيرها) وتجاهل تبدلات التشغيل/الإيقاف العابرة افتراضيًا (`--include-service-state` لتضمينها) |
| 3 | `tasks` | مخرجات `schtasks.exe /Query /XML ONE` المستقلة عن لغة النظام، مع مسار بديل عبر `%SystemRoot%\System32\Tasks` | تعمل بدقة على جميع لغات Windows (العربية، الإنجليزية، وغيرها) دون التأثر بترجمة الأعمدة |
| 4 | `startup` | مفاتيح `Run` و`RunOnce` و`Policies\Explorer\Run` في `HKLM`/`HKCU` + مجلدات بدء التشغيل للمستخدم ولجميع المستخدمين | تجاهل ملف `desktop.ini` تلقائيًا |
| 5 | `registry` | مسارات سجل مختارة وعالية الأهمية في `HKLM` و`HKCU` + دعم مسارات مخصصة عبر `--reg-path` لأي فرع (`HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`) | عمق بحث محدد وتجاهل المسارات المؤقتة المزعجة مثل `MuiCache` و`BagMRU` و`UserAssist` و`RecentDocs` |
| 6 | `env` | متغيرات البيئة الدائمة للنظام (`HKLM\...\Session Manager\Environment`) وللمستخدم (`HKCU\Environment`) | تحليل ذكي لمسارات `PATH` يعرض المسارات المضافة والمحذوفة مباشرةً بدل نصوص طويلة غير مقروءة |
| 7 | `hosts` | ملف `%SystemRoot%\System32\drivers\etc\hosts` (قابل للتخصيص عبر `--hosts-path`) | رصد الإضافات والحذف وتغيير عناوين IP المرتبطة بالنطاقات، بالإضافة لبصمة `SHA-256` |
| 8 | `folders` | المجلدات والملفات في المستوى الأول داخل `Program Files` و`Program Files (x86)` و`ProgramData` و`AppData\Roaming` و`AppData\Local` و`AppData\LocalLow` + أي مجلدات إضافية عبر `--dir` | تجاهل تغيرات وقت التعديل العابرة للمجلدات افتراضيًا (`--include-folder-mtimes` لتضمينها) |

---

## التثبيت والبناء

### التثبيت عبر Scoop على Windows (موصى به)

</div>

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/installdiff
```

<div dir="rtl">

### البناء من المصدر (يتطلب Rust 1.86 أو أحدث — Edition 2024)

</div>

```powershell
git clone https://github.com/byahmadammar/installdiff.git
cd installdiff
cargo build --release --locked
# الملف التنفيذي الناتج: target\release\installdiff.exe
```

<div dir="rtl">

أو التثبيت المباشر في `PATH`:

</div>

```powershell
cargo install --path . --locked
```

<div dir="rtl">

> **ملاحظة:** أوامر الالتقاط المباشر (`watch` و`snapshot`) تعمل على نظام **Windows**، بينما أوامر التحليل والمقارنة وتصدير ملف التراجع (`diff` و`export-undo` / `export-reg` و`inspect`) تعمل على **Windows وLinux وmacOS** لتحليل اللقطات المأخوذة مسبقًا من أي جهاز.

---

## أمثلة الاستخدام السريع

### ١. مراقبة برنامج تثبيت بشكل مباشر (`watch -- <installer>`)

</div>

```powershell
# تشغيل افتراضي: يطبع التقرير في الطرفية ويحفظ حزمة كاملة داخل .\installdiff-runs\
installdiff watch -- .\MyAppSetup.exe /S

# تثبيت حزمة MSI مع حفظ تقرير HTML التفاعلي (بدون JS) في مجلد محدد عبر -o / --out
installdiff watch --format html -o .\audit-myapp -- msiexec.exe /i .\MyApp.msi /qn

# لبرامج التثبيت التي تُطلق عملية فرعية وتنتهي سريعًا:
installdiff watch --pause --undo-reg .\rollback.reg --report .\report.md --format markdown -- .\Bootstrapper.exe

# حصر الفحص في نطاقات محددة دون حفظ ملفات على القرص
installdiff watch --only programs,services,registry,env --no-save -- .\Setup.exe
```

<div dir="rtl">

### ٢. الالتقاط اليدوي على مرحلتين وتوليد تقارير HTML أو Markdown

</div>

```powershell
# 1. التقاط حالة النظام قبل التثبيت
installdiff snapshot -o before.json --label "before-install"

# 2. تنفيذ التثبيت يدويًا (وإعادة التشغيل إذا لزم الأمر)

# 3. التقاط حالة النظام بعد التثبيت
installdiff snapshot --out after.json --label "after-install"

# 4. توليد تقرير HTML أو Markdown مع ملف التراجع .reg
installdiff diff before.json after.json --format html -o report.html --undo-reg undo.reg
installdiff diff before.json after.json --format markdown --out report.md --redact
```

<div dir="rtl">

### ٣. تصدير ملف التراجع (`export-undo` / `export-reg`) وفحص اللقطات مع الحجب (`inspect --redact`)

</div>

```powershell
# تصدير ملف التراجع (الأمر export-reg مرادف مباشر للأمر export-undo)
installdiff export-undo --before before.json --after after.json -o undo.reg
installdiff export-reg --diff diff.json --out undo_utf8.reg --reg-encoding utf8 --no-comments

# عرض ملخص اللقطة مع حجب اسم الجهاز ومسارات المستخدم عبر --redact
installdiff inspect before.json --redact --no-color
```

<div dir="rtl">

---

## التحصينات الأمنية وميزات ملف التراجع `.reg`

- **حماية مفاتيح النظام الأساسية في `.reg`**: تطبيع صارم لمسارات السجل يمنع إصدار أوامر حذف عودية `[-key]` لجذور الفروع (`HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`) وحاويات النظام الأساسية وفئات `HKCR` المدمجة، مع رفض محارف التحكم و`BiDi` وحقن الأقواس `[`/`]`، والتحويل التلقائي غير الفاقد إلى `hex(1):` عند الحاجة.
- **توافق كامل مع `Windows Registry Editor Version 5.00`**: حفظ افتراضي بترميز `UTF-16LE` مع `BOM` وفواصل `CRLF` لدعم العربية وجميع محارف Unicode بدقة في `regedit.exe`.
- **تحصين جداول GFM / Markdown (`--format markdown`)**: تهريب علامات `|` بقاعدة تكافؤ الشرطات المائلة العكسية (`2k+1`) بحيث لا تؤدي مسارات Windows المنتهية بشرطة مائلة قبل `|` إلى كسر أعمدة الجدول، واستخدام عنصر نائب آمن `_(empty)_` لمنع انفتاح أسوار الكود الفارغة.
- **تطهير المخرجات وحجب الأسرار المتقدم (`--redact`)**: إزالة محارف التوجيه المخفية `BiDi` وتسلسلات الهروب `ANSI/OSC/C1` من تقارير الطرفية وHTML وMarkdown ورسائل الخطأ مع الحفاظ الكامل على النصوص العربية والرموز التعبيرية، وحجب الأسرار في معاملات سطر الأوامر بما في ذلك القيم متعددة الكلمات المحاطة بعلامات اقتباس خارجية (`"--password=my super secret"`).

---

## الاختبارات وفحص جودة الكود

</div>

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

<div dir="rtl">

---

## الترخيص

مرخّص بموجب رخصة **MIT** — راجع ملف [LICENSE](LICENSE).

</div>
