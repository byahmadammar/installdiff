<a id="installdiff"></a>

<p align="center">
  <img src="assets/banner.svg" alt="InstallDiff — Audit Windows installers with clean diffs and undo .reg" width="100%" />
</p>

<p align="center">
  <strong>Snapshot Windows system state before and after any installer — generate clean diff reports and lossless undo <code>.reg</code> rollback scripts.</strong><br/>
  <strong>التقط حالة نظام Windows قبل وبعد أي ملف تثبيت — واحصل على تقرير فروقات واضح وملف تراجع <code>.reg</code> جاهز للاستعادة.</strong>
</p>

<p align="center">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.85%2B-DEA584?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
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

Windows installers frequently scatter changes across Uninstall entries, background services, scheduled tasks, startup hooks, registry subtrees, persistent `PATH`/environment variables, the `hosts` file, and `Program Files`/`AppData` folders. **InstallDiff** gives developers, system administrators, and security reviewers a crisp before/after audit trail and a ready-to-review registry rollback script in a single command.

---

## What InstallDiff Snapshots

| # | Scope (`--only`/`--skip`) | Windows Sources Inspected | Noise Controls |
| - | --- | --- | --- |
| 1 | `programs` | `HKLM`/`HKCU` 64-bit & 32-bit (`WOW6432Node`) `Uninstall` keys | Skips empty placeholder keys and `SystemComponent=1` (opt-in via `--include-system-components`) |
| 2 | `services` | `HKLM\SYSTEM\CurrentControlSet\Services` + live Win32 SCM status enrichment | Diffs structural config (`ImagePath`, `Start`, `Type`, `ObjectName`, `Description`); ignores transient `Running`/`Stopped` ticks by default (`--include-service-state` to include) |
| 3 | `tasks` | Locale-independent `schtasks.exe /Query /XML ONE` with `%SystemRoot%\System32\Tasks` XML fallback | Parses triggers, principals, run level, enabled state, `Exec` and `ComHandler` actions across any Windows display language |
| 4 | `startup` | `Run`, `RunOnce`, and `Policies\Explorer\Run` (`HKLM`/`HKCU` 64/32) + User & Common Startup folders | Ignores `desktop.ini` |
| 5 | `registry` | Curated high-signal subtrees across `HKLM` & `HKCU` + unlimited custom `--reg-path HIVE\Subkey[@DEPTH]` across `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC` | Bounded recursion depth; skips noisy OS caches (`MuiCache`, `BagMRU`, `UserAssist`, `RecentDocs`, `CloudStore`) |
| 6 | `env` | Persistent Machine (`HKLM\...\Session Manager\Environment`) and User (`HKCU\Environment`) registry keys | Semantic `PATH` diffing (exact entries added/removed, case- and trailing-slash-normalized) rather than unreadable raw string dumps |
| 7 | `hosts` | `%SystemRoot%\System32\drivers\etc\hosts` (overridable via `--hosts-path`) | Tracks semantic hostname/IP additions, removals, and repoints plus SHA-256 & raw line changes |
| 8 | `folders` | Top-level entries in `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Roaming`, `AppData\Local`, `AppData\LocalLow` + custom `--dir` paths | Ignores noisy directory mtime ticks by default (`--include-folder-mtimes` to include) |

---

## Installation & Building

### Build natively on Windows (MSVC or GNU)

Requires Rust 1.85+ (Edition 2024):

```powershell
git clone https://github.com/byahmadammar/installdiff.git
cd installdiff
cargo build --release
# Binary is at: target\release\installdiff.exe
```

Or install directly onto your `PATH`:

```powershell
cargo install --path .
```

### Cross-check / build for Windows from Linux or macOS

```bash
rustup target add x86_64-pc-windows-gnu
cargo check --target x86_64-pc-windows-gnu
```

> **Note:** Live system snapshotting (`watch`, `snapshot`) runs natively on Windows. Offline analysis commands (`diff`, `export-undo`, `inspect`) run on **Windows, Linux, and macOS**, so you can capture snapshots on a Windows VM and analyze or export `.reg` rollback scripts on any machine.

---

## Quick Start

### 1. Watch an installer end-to-end (`watch -- <installer>`)

```powershell
# Basic run: prints diff report to stdout AND writes a timestamped bundle under .\installdiff-runs\
# containing before.json, after.json, diff.json, report.txt, and undo.reg
installdiff watch -- .\MyAppSetup.exe /S
```

```powershell
# MSI installer with explicit output directory and Markdown report
installdiff watch --format markdown --out-dir .\audit-myapp -- msiexec.exe /i .\MyApp.msi /qn
```

```powershell
# Self-elevating or bootstrapper installers that spawn a child process and return early:
# Wait for Enter before capturing the AFTER snapshot (or use --wait-after 10)
installdiff watch --pause --undo-reg .\rollback.reg --report .\report.md --format markdown -- .\Bootstrapper.exe
```

```powershell
# Add custom registry subtrees (with optional @DEPTH) and extra folders
installdiff watch `
  --reg-path "HKCU\SOFTWARE\MyVendor@6" `
  --reg-path "HKLM\SOFTWARE\MyVendor@6" `
  --dir "C:\Tools" `
  --out-dir .\audit-custom `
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
installdiff snapshot -o after.json --label "after-myapp"

# 4. Diff snapshots, save Markdown report, and export undo .reg
installdiff diff before.json after.json --format markdown --report report.md --undo-reg undo.reg
```

### 3. Standalone undo `.reg` export & snapshot inspection

```powershell
# Export undo .reg from two snapshots or a previously saved diff.json
installdiff export-undo --before before.json --after after.json -o undo.reg
installdiff export-undo --diff diff.json -o undo_utf8.reg --reg-encoding utf8 --no-comments

# Inspect summary counts of any saved snapshot
installdiff inspect before.json
```

---

## Sample Output

### Diff Report (`text` format)

```text
============================================================
  InstallDiff Report
============================================================
  Command  : .\AcmeSetup.exe /S
  Exit Code: 0 (success)
  Duration : 4.82s
  Host     : WORKSTATION-01 (windows/x86_64)

Summary
  Installed Programs : 1
  Windows Services   : 1
  Scheduled Tasks    : 1
  Startup Entries    : 1
  Registry           : +2 keys, -0 keys, ~2 value changes
  Environment / PATH : 2
  Hosts File         : 1
  Top-Level Folders  : 1
  Total Changes      : 11

--- Installed Programs (1) ---
  [+] Acme Suite (3.4.5) — Acme Corp [HKLM64] @ C:\Program Files\Acme Suite

--- Windows Services (1) ---
  [+] AcmeTelemetrySvc (Acme Telemetry) [Automatic, Win32OwnProcess] -> C:\Program Files\Acme Suite\telemetry.exe

--- Scheduled Tasks (1) ---
  [+] \Acme\DailyUpdate (enabled) triggers=[CalendarTrigger] -> C:\Program Files\Acme Suite\updater.exe --silent

--- Environment & PATH (2) ---
  Machine Environment:
    PATH:
      [+] C:\Program Files\Acme Suite\bin
  User Environment:
    [+] ACME_HOME = C:\Program Files\Acme Suite

--- Hosts File (1) ---
  Path: C:\Windows\System32\drivers\etc\hosts
  [+] telemetry.acme.local -> 0.0.0.0

--- Top-Level Folders (1) ---
  Program Files (C:\Program Files)
      [+] Acme Suite [dir]
```

### Exported Undo `.reg` (`Windows Registry Editor Version 5.00`)

```reg
Windows Registry Editor Version 5.00

; Generated by InstallDiff v1.0.0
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

#### Undo `.reg` Design Guarantees
- **Standard Windows v5.00 format**: CRLF line endings (`\r\n`) and `UTF-16LE` with BOM (`FF FE`) by default so non-ASCII paths and values (Arabic, CJK, accented characters) import cleanly in `regedit.exe` and `reg import`. Use `--reg-encoding utf8` if you want plain UTF-8 output for CI/text inspection.
- **Lossless type fidelity**: Handles `REG_SZ` (including `hex(1):` fallback for multiline strings), `REG_EXPAND_SZ` (`hex(2):`), `REG_MULTI_SZ` (`hex(7):`), `REG_DWORD` (`dword:`), `REG_QWORD` (`hex(b):`), `REG_BINARY` (`hex:`), `REG_DWORD_BIG_ENDIAN` (`hex(5):`), default `@=` values, and arbitrary `REG_*` types with `regedit`-compatible 80-column `,\` line continuations.
- **Minimal & ordered rollbacks**: Collapses redundant child deletions under added ancestor keys (`[-Parent]` deletes the full subtree) and orders recreated removed keys parent-before-child.

---

## Safety & Permissions Notes

- **Read-only by design**: `InstallDiff` never modifies the registry, services, tasks, or files during `snapshot` or `watch` (aside from running the installer command you pass after `--`).
- **Administrator elevation**: Running from an elevated PowerShell/CMD prompt is recommended so InstallDiff can inspect restricted `HKLM` subkeys, all services, and all machine scheduled tasks. Any restricted item encountered without elevation is logged cleanly as a non-fatal warning rather than aborting the snapshot.
- **Always review `undo.reg` before importing**: Registry rollbacks only undo registry changes (not files, services' binaries, or scheduled task XML files) and should be inspected before running `reg import undo.reg`.

## Privacy & Data Handling

- **100% Local & Offline**: `InstallDiff` makes zero outbound network calls and collects zero telemetry.
- **What `installdiff-runs/` Contains**: By default, `watch` writes `before.json`, `after.json`, `diff.json`, `report.*`, and `undo.reg`. Unredacted snapshots include hostnames, user profile paths, task principals, persistent environment variables (including `HKCU\Environment` and `Session Manager\Environment`), and `hosts` entries. Use `--no-snapshots` or `--no-save` to minimize disk artifacts.
- **Redacted Reports & Snapshots (`--redact`)**: Pass `--redact` to `watch`, `snapshot`, or `diff` to scrub hostnames, OS usernames in paths, task principals, sensitive environment variables (across both `env` and `Environment` registry keys), and installer CLI credentials before sharing files. Installer command comments written into `undo.reg` are automatically scrubbed for common CLI password/token/key flags.

---

## Development & Verification

```bash
# Run full unit & integration test suite
cargo test

# Strict zero-warning Clippy (including pedantic lints)
cargo clippy --all-targets -- -D warnings

# Verify native Windows Win32 API bindings from Linux/macOS
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
```

---

## License

MIT License — see [LICENSE](LICENSE).

---
---

<div dir="rtl" id="installdiff-العربية">

# InstallDiff (العربية)

**[English](#installdiff)** | **العربية**

> أداة سطر أوامر (CLI) سريعة ومكتوبة بلغة **Rust** لنظام **Windows**، تلتقط لقطة شاملة لحالة النظام قبل وبعد تشغيل أي ملف تثبيت (`watch -- <installer>`)، وتُنتج تقرير فروقات واضحًا (بصيغة نصية أو Markdown أو JSON)، مع تصدير ملف تراجع قياسي بصيغة `.reg` للتراجع عن تعديلات السجل (Registry).

---

## لماذا InstallDiff؟

كثيرًا ما تقوم برامج التثبيت على Windows بإجراء تعديلات متفرقة في قائمة البرامج المثبتة، وخدمات النظام، والمهام المجدولة، وعناصر بدء التشغيل، ومفاتيح السجل (Registry)، ومتغيرات البيئة و`PATH`، وملف `hosts`، ومجلدات `Program Files` و`AppData`. تمنحك **InstallDiff** رؤية دقيقة وواضحة لكل ما تغيّر على جهازك بأمر واحد، مع ملف `.reg` جاهز للمراجعة والتراجع عن تغييرات السجل.

---

## النطاقات الثمانية التي تراقبها الأداة

| # | النطاق (`--only`/`--skip`) | المصادر التي يتم فحصها في Windows | تقليل الضوضاء |
| - | --- | --- | --- |
| 1 | `programs` | مفاتيح `Uninstall` في `HKLM` و`HKCU` لنظامي 64-bit و32-bit (`WOW6432Node`) | تجاهل المفاتيح الفارغة ومكونات النظام المخفية `SystemComponent=1` افتراضيًا (يمكن تضمينها عبر `--include-system-components`) |
| 2 | `services` | `HKLM\SYSTEM\CurrentControlSet\Services` مع إثراء الحالة الحية من Service Control Manager | مقارنة الإعدادات البنيوية للخدمة وتجاهل تبدلات التشغيل/الإيقاف العابرة افتراضيًا (`--include-service-state` لتضمينها) |
| 3 | `tasks` | مخرجات `schtasks.exe /Query /XML ONE` المستقلة عن لغة النظام، مع مسار بديل عبر `%SystemRoot%\System32\Tasks` | تعمل بدقة على جميع لغات Windows (العربية، الإنجليزية، وغيرها) دون التأثر بترجمة الأعمدة |
| 4 | `startup` | مفاتيح `Run` و`RunOnce` و`Policies\Explorer\Run` في `HKLM`/`HKCU` + مجلدات بدء التشغيل للمستخدم ولجميع المستخدمين | تجاهل ملف `desktop.ini` تلقائيًا |
| 5 | `registry` | مسارات سجل مختارة وعالية الأهمية في `HKLM` و`HKCU` + دعم مسارات مخصصة عبر `--reg-path` لأي فرع (`HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`) | عمق بحث محدد وتجاهل المسارات المؤقتة المزعجة مثل `MuiCache` و`BagMRU` و`UserAssist` و`RecentDocs` |
| 6 | `env` | متغيرات البيئة الدائمة للنظام (`HKLM\...\Session Manager\Environment`) وللمستخدم (`HKCU\Environment`) | تحليل ذكي لمسارات `PATH` يعرض المسارات المضافة والمحذوفة مباشرةً بدل نصوص طويلة غير مقروءة |
| 7 | `hosts` | ملف `%SystemRoot%\System32\drivers\etc\hosts` (قابل للتخصيص عبر `--hosts-path`) | رصد الإضافات والحذف وتغيير عناوين IP المرتبطة بالنطاقات، بالإضافة لبصمة `SHA-256` |
| 8 | `folders` | المجلدات والملفات في المستوى الأول داخل `Program Files` و`Program Files (x86)` و`ProgramData` و`AppData\Roaming` و`AppData\Local` و`AppData\LocalLow` + أي مجلدات إضافية عبر `--dir` | تجاهل تغيرات وقت التعديل العابرة للمجلدات افتراضيًا (`--include-folder-mtimes` لتضمينها) |

---

## التثبيت والبناء من المصدر

يتطلب البناء **Rust 1.85** أو أحدث (Edition 2024):

</div>

```powershell
git clone https://github.com/byahmadammar/installdiff.git
cd installdiff
cargo build --release
# الملف التنفيذي الناتج: target\release\installdiff.exe
```

<div dir="rtl">

أو التثبيت المباشر في `PATH`:

</div>

```powershell
cargo install --path .
```

<div dir="rtl">

> **ملاحظة:** أوامر الالتقاط المباشر (`watch` و`snapshot`) تعمل على نظام **Windows**، بينما أوامر التحليل والمقارنة وتصدير ملف التراجع (`diff` و`export-undo` و`inspect`) تعمل على **Windows وLinux وmacOS** لتحليل اللقطات المأخوذة مسبقًا من أي جهاز.

---

## أمثلة الاستخدام السريع

### ١. مراقبة برنامج تثبيت بشكل مباشر (`watch -- <installer>`)

</div>

```powershell
# تشغيل افتراضي: يطبع التقرير في الطرفية ويحفظ حزمة كاملة داخل .\installdiff-runs\
# تتضمن before.json و after.json و diff.json والتقرير وملف undo.reg
installdiff watch -- .\MyAppSetup.exe /S

# تثبيت حزمة MSI مع حفظ تقرير Markdown وملف التراجع في مجلد محدد
installdiff watch --format markdown --out-dir .\audit-myapp -- msiexec.exe /i .\MyApp.msi /qn

# لبرامج التثبيت التي تُطلق عملية فرعية وتنتهي سريعًا:
# استخدم --pause للانتظار حتى تضغط Enter بعد اكتمال التثبيت (أو --wait-after 10)
installdiff watch --pause --undo-reg .\rollback.reg --report .\report.md --format markdown -- .\Bootstrapper.exe

# إضافة مسارات سجل مخصصة (مع تحديد العمق @DEPTH) ومجلدات إضافية
installdiff watch `
  --reg-path "HKCU\SOFTWARE\MyVendor@6" `
  --reg-path "HKLM\SOFTWARE\MyVendor@6" `
  --dir "C:\Tools" `
  --out-dir .\audit-custom `
  -- .\Setup.exe

# حصر الفحص في نطاقات محددة دون حفظ ملفات على القرص
installdiff watch --only programs,services,registry,env --no-save -- .\Setup.exe
```

<div dir="rtl">

### ٢. الالتقاط اليدوي على مرحلتين (مناسب للتثبيت اليدوي أو عند الحاجة لإعادة التشغيل)

</div>

```powershell
# 1. التقاط حالة النظام قبل التثبيت
installdiff snapshot -o before.json --label "before-install"

# 2. تنفيذ التثبيت يدويًا (وإعادة التشغيل إذا لزم الأمر)

# 3. التقاط حالة النظام بعد التثبيت
installdiff snapshot -o after.json --label "after-install"

# 4. توليد تقرير الفروقات وملف التراجع .reg
installdiff diff before.json after.json --format markdown --report report.md --undo-reg undo.reg
```

<div dir="rtl">

### ٣. تصدير ملف التراجع `.reg` وفحص اللقطات المحفوظة

</div>

```powershell
# تصدير ملف التراجع من لقطتين أو من ملف diff.json محفوظ مسبقًا
installdiff export-undo --before before.json --after after.json -o undo.reg
installdiff export-undo --diff diff.json -o undo_utf8.reg --reg-encoding utf8 --no-comments

# عرض ملخص سريع لمحتويات أي لقطة محفوظة
installdiff inspect before.json
```

<div dir="rtl">

---

## ميزات ملف التراجع `.reg` وإرشادات الأمان

- **توافق كامل مع `Windows Registry Editor Version 5.00`**: يتم حفظ الملف افتراضيًا بترميز `UTF-16LE` مع علامة `BOM (FF FE)` وفواصل أسطر `CRLF` لضمان استيراد النصوص العربية وجميع محارف Unicode بدقة عبر `regedit.exe` أو `reg import` (مع توفر خيار `--reg-encoding utf8` عند الحاجة).
- **حفظ دقيق لجميع أنواع قيم السجل**: يدعم `REG_SZ` (مع تحويل تلقائي إلى `hex(1):` للنصوص متعددة الأسطر)، و`REG_EXPAND_SZ`، و`REG_MULTI_SZ`، و`REG_DWORD`، و`REG_QWORD`، و`REG_BINARY`، والقيمة الافتراضية `@=`، مع تقسيم أسطر الـ hex الطويلة وفق معيار `regedit.exe`.
- **تراجع ذكي ومرتب**: يدمج حذف المفاتيح الفرعية تحت المفتاح الأب المضاف (`[-Parent]`) لتجنب التكرار، ويُعيد إنشاء المفاتيح المحذوفة بترتيب الأب قبل الابن.
- **قراءة فقط وآمنة**: لا تعدّل الأداة أي مفاتيح سجل أو ملفات نظام أثناء الفحص. يُنصح بتشغيلها بصلاحيات المسؤول (**Run as Administrator**) لقراءة جميع مفاتيح `HKLM` والخدمات والمهام المجدولة، ومراجعة ملف `undo.reg` يدويًا قبل استيراده.

---

## الاختبارات وفحص جودة الكود

</div>

```bash
# تشغيل جميع اختبارات الوحدات والاختبارات التكاملية
cargo test

# فحص Clippy الصارم بدون أي تحذيرات
cargo clippy --all-targets -- -D warnings

# التحقق من توافق شيفرة Windows API الأصلية على هدف x86_64-pc-windows-gnu
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
```

<div dir="rtl">

---

## الترخيص

مرخّص بموجب رخصة **MIT** — راجع ملف [LICENSE](LICENSE).

</div>
