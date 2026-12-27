# Security Policy — InstallDiff

InstallDiff snapshots Windows system state before and after running an installer, renders clean diff reports, and exports Windows Registry Editor v5.00 undo `.reg` scripts.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `1.0.x` (`main`) | Supported |
| Older snapshots | Unsupported — upgrade to the latest release or build from `main` |

## Security Boundaries & Safe Defaults

- **Offline / Zero Telemetry:** InstallDiff includes zero networking clients, zero telemetry SDKs, and zero auto-updaters.
- **Read-Only Inspection Commands:** `snapshot`, `diff`, `inspect`, and `export-undo` never modify Windows Registry keys, services, scheduled tasks, or system files; they only read state and write explicitly requested output files.
- **Installer Trust Boundary (`installdiff watch`):** Running `installdiff watch -- <installer>` intentionally executes the user-supplied installer binary under the caller's token. Always test untrusted installers inside **Windows Sandbox** or a disposable VM rather than on a production workstation.
- **Undo `.reg` Review:** Generated `undo.reg` scripts are **never** imported automatically. Always inspect the exported `.reg` file (including key deletion `[-HKEY_...]` and value deletion `=-` directives) before running `reg import` or `regedit.exe`.
- **Locked Dependency Resolution:** `Cargo.lock` is committed and CI/release workflows enforce `--locked` builds.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as `.reg` escaping/injection bugs that could corrupt unintended registry keys, Win32 FFI memory-safety flaws, or parser panics).

Report vulnerabilities privately via **GitHub Security Advisories**:
<https://github.com/byahmadammar/installdiff/security/advisories/new>

Please include:
- InstallDiff version (`installdiff --version`) and target OS version
- Minimal synthetic reproduction steps (e.g. snapshot JSON fixtures or synthetic `.reg` diff inputs)
- Expected vs. observed behavior

We aim to acknowledge reports within **48 hours** and publish fixes with regression tests in `tests/`.

## Release Verification Procedure

Every tagged GitHub Release ships per-archive `.sha256` sidecars, a consolidated `SHA256SUMS.txt`, a CycloneDX 1.5 JSON SBOM (`installdiff-v<version>-sbom.cdx.json`), and GitHub SLSA Build Provenance attestations.

### 1. Verify Archive Integrity (`SHA-256`)

Windows (PowerShell):
```powershell
$expected = (Get-Content .\installdiff-v1.0.0-x86_64-pc-windows-msvc.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
$actual = (Get-FileHash .\installdiff-v1.0.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
Write-Host "SHA-256 verified: $actual"
```

Linux:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### 2. Verify SLSA Build Provenance (`gh`)

```bash
gh attestation verify installdiff-v1.0.0-x86_64-pc-windows-msvc.zip --repo byahmadammar/installdiff
```

### 3. Inspect Dependency Inventory (SBOM)

Inspect `installdiff-v<version>-sbom.cdx.json` to audit all locked Cargo crates and licenses included in the release.
