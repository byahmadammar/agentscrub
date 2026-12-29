# Security Policy — AgentScrub

AgentScrub processes untrusted terminal logs and optionally exposes a local Model Context Protocol (MCP) `stdio` server. It is designed for local-only execution with zero network access and `#![forbid(unsafe_code)]`.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `0.1.x` (`main`) | Supported |
| Older snapshots | Unsupported — upgrade to the latest release or build from `main` |

## Security Boundaries & Safe Defaults

- **Offline / Zero Telemetry:** AgentScrub performs zero outbound network requests and contains zero telemetry SDKs.
- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced at the crate level (`Cargo.toml`).
- **Least-Privilege MCP Server (`agentscrub mcp`):**
  - Command execution (`run_and_scrub`) is **disabled by default** and requires the explicit `--allow-exec` CLI flag.
  - Secret redaction is **enabled by default** and cannot be disabled by MCP tool callers unless the operator explicitly starts the server with `--no-redact`.
  - Inbound JSON-RPC stdio frames and `scrub_file` reads enforce a **16 MiB** hard ceiling (`MAX_MCP_FRAME_BYTES` / `MAX_FILE_BYTES`), and `scrub_file` only reads regular files (rejecting directories, FIFOs, and device nodes).
- **Non-Leaking Audits & Error Diagnostics:** `agentscrub audit`, MCP `analyze_secrets`, CLI stderr diagnostics, MCP JSON-RPC/tool error responses, and `RedactStyle::Indexed` never emit raw secret values or cryptographic hashes of secrets.
- **Terminal Hijack, `BiDi` Trojan-Source & Secret-Smuggling Defense:**
  - Strips 7-bit and 8-bit C1 control sequences (`U+0080..=U+009F`, including `U+009B` CSI, `U+009D` OSC 52 clipboard hijacks, `U+0090` DCS, and `U+009F` APC), Unicode `BiDi` Trojan-Source overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`), and protects error/panic diagnostics from `\r`, cursor-up, erase-line, and backspace log-spoofing erasure.
  - Detects and redacts secrets smuggled with zero-width/format characters (`U+200B..=U+200D`, `U+2060`, `U+FEFF`, `U+00AD`, `U+034F`), `BiDi` overrides, NUL bytes, ANSI/C1 splits, or OSC-8 hyperlink payloads.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as secret-redaction bypasses, MCP authorization/resource-limit bypasses, or parser panics/DoS).

Report vulnerabilities privately via **GitHub Security Advisories**:
<https://github.com/byahmadammar/agentscrub/security/advisories/new>

Please include:
- AgentScrub version (`agentscrub --version`) and target OS/architecture
- Minimal synthetic reproduction steps (never include live credentials or tokens)
- Expected vs. observed security boundary behavior

We aim to acknowledge reports within **48 hours** and publish fixes with regression tests in `tests/`.

## Release Verification Procedure

Every tagged GitHub Release publishes per-archive `.sha256` sidecars, a consolidated `SHA256SUMS.txt`, a CycloneDX 1.5 JSON SBOM (`agentscrub-v<version>-sbom.cdx.json`), and GitHub SLSA Build Provenance attestations.

### 1. Verify Archive Integrity (`SHA-256`)

Linux / macOS:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Windows (PowerShell):
```powershell
$expected = (Get-Content .\agentscrub-v0.1.0-x86_64-pc-windows-msvc.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
$actual = (Get-FileHash .\agentscrub-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
Write-Host "SHA-256 verified: $actual"
```

### 2. Verify SLSA Build Provenance (`gh`)

```bash
gh attestation verify agentscrub-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo byahmadammar/agentscrub
```

### 3. Inspect Dependency Inventory (SBOM)

Inspect `agentscrub-v<version>-sbom.cdx.json` to audit every transitive Rust crate and SPDX license included in the release.
