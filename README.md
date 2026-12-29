<p align="center">
  <img src="assets/banner.svg" alt="AgentScrub — Compress and redact noisy coding-agent terminal logs" width="100%" />
</p>

<p align="center">
  <strong>Compress and redact noisy coding-agent terminal logs — save LLM context tokens and prevent accidental secret leaks.</strong><br/>
  <strong>اضغط ونظّف سجلات الطرفية الصاخبة لوكلاء البرمجة — وفّر توكنات السياق وامنع تسريب المفاتيح والأسرار تلقائياً.</strong>
</p>

<p align="center">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.80%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.80+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License: MIT" /></a>
  <a href="https://github.com/byahmadammar/agentscrub/actions"><img src="https://img.shields.io/github/actions/workflow/status/byahmadammar/agentscrub/ci.yml?style=for-the-badge&label=CI" alt="CI Status" /></a>
  <a href="#mcp-stdio-server"><img src="https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-8b5cf6?style=for-the-badge" alt="MCP Ready" /></a>
  <a href="#development--verification"><img src="https://img.shields.io/badge/Clippy-0%20warnings-22c55e?style=for-the-badge" alt="Clippy 0 warnings" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe-forbid-10b981?style=for-the-badge" alt="unsafe forbid" /></a>
</p>

<p align="center">
  <strong>Language / اللغة:</strong> <a href="#english">English</a> · <a href="#العربية">العربية</a>
</p>

---

## English

### Why AgentScrub?

Modern coding agents (Claude Code, Codex, Cursor, Aider, Antigravity, Copilot CLI) run `cargo`, `npm`, `pytest`, `docker`, and `git` constantly. Raw terminal output creates two costly problems:

1. **Massive token waste:** ANSI escape sequences, `\r` progress redraws, Braille spinners, Docker layer updates, and repetitive timestamped `INFO` lines regularly inflate build/test logs by **5×–30×** before the LLM ever sees the real compiler error.
2. **Accidental & adversarial secret leakage:** Environment dumps, curl debug headers, database URLs, JWTs, multi-line or JSON-escaped PEM/PGP private keys, cloud credentials, and terminal-smuggled tokens printed to `stdout`/`stderr` end up inside LLM prompts and agent transcripts.

**AgentScrub** is a fast, zero-runtime-dependency, cross-platform Rust CLI and optional **MCP (Model Context Protocol) stdio server** built specifically to sit between terminal tools and coding agents.

---

### Real-World Example & Aegis Native Terminal Report

<p align="center">
  <img src="docs/screenshots/agentscrub-stats.png" alt="AgentScrub Aegis Native Terminal Report (--stats)" width="820" />
</p>

Piping a noisy 248-line build log (containing 100 `\r` progress frames, 40 Braille spinner lines, 200 timestamped worker logs, 604 ANSI escape codes, an OpenAI key, a PostgreSQL URL password, and a Rust compiler error) through `agentscrub --stats --summary-footer`:

**Scrubbed stdout (sent to your coding agent):**

```text
Downloading registry index [==========] 100%
⠏ Building workspace (7.8s)
2026-12-25T10:00:01Z INFO worker=1 compiled crate unit in 11ms
  ... [195 similar lines collapsed]
2026-12-25T10:03:17Z INFO worker=197 compiled crate unit in 57ms
2026-12-25T10:03:18Z INFO worker=198 compiled crate unit in 58ms
2026-12-25T10:03:19Z INFO worker=199 compiled crate unit in 59ms
2026-12-25T10:03:20Z INFO worker=200 compiled crate unit in 10ms
OPENAI_API_KEY=[REDACTED:OPENAI_KEY]
DATABASE_URL=postgres://admin:[REDACTED:URL_CREDENTIALS]@db.internal:5432/prod
error[E0382]: borrow of moved value: `payload`
  --> src/worker.rs:42:18
   |
42 |     send(payload);
   |          ^^^^^^^ value used here after move
[AgentScrub: 248 -> 15 lines | ~9,908 -> ~290 tokens (-97.1%) | 2 secret(s) redacted]
```

**Aegis Native report printed to `stderr` (never pollutes piped `stdout`, auto-disables ANSI on non-TTYs or `--no-color`):**

```text
AgentScrub Report
  ──────────────────────────────────────────────────────
  Metric       Input        Output       Saved   Savings
  Lines:         248  ->        15        -233     94.0%
  Bytes:      21,524  ->       701     -20,823     96.7%
  Tokens~:     9,908  ->       290      -9,618     97.1%
  ──────────────────────────────────────────────────────
  Stages:   ANSI 604  ·  Progress 139  ·  Dedup 194  ·  ErrorCtx 10
  Secrets:  2 redacted  (OPENAI_KEY=1, URL_CREDENTIALS=1)
  Elapsed:  0.84 ms  ·  estimator: bpe-approx
```

**Aligned `agentscrub audit` report (zero raw secret values ever printed; exits `2` with `--fail-on-secrets`):**

```text
AgentScrub Audit  ·  3 secret(s) detected
  ──────────────────────────────────────────────────────
    Line  Rule                Placeholder
      14  OPENAI_KEY          [REDACTED:OPENAI_KEY]
      29  URL_CREDENTIALS     [REDACTED:URL_CREDENTIALS]
      87  PEM_PRIVATE_KEY     [REDACTED:PEM_PRIVATE_KEY]
```

---

### Pipeline Architecture

```mermaid
flowchart LR
    A["Raw Terminal Log<br/>(stdin / files / exec / MCP)"] --> B["Stage 1: ANSI, C1 & BiDi Defense<br/>Strip CSI/OSC 52/C1/BiDi + resolve \\r & cursor-up"]
    B --> C["Stage 2: Progress & Spinners<br/>Collapse Braille/ASCII spinners, bars, Docker & git streams"]
    C --> D["Stage 3: Error-Aware Dedup<br/>Protect errors & stack traces; collapse exact, fuzzy & cyclic noise"]
    D --> E["Stage 4: Secret Redaction<br/>25+ regex rules + PEM/PGP + zero-width anti-smuggling + entropy"]
    E --> F["Stage 5: Token & Audit Report<br/>Aegis Native tabular stats / audit + clean output"]
```

---

### Key Features

- **Full ANSI, 8-Bit C1, OSC 52 & `BiDi` Terminal Sanitization:**
  - UTF-8-safe single-pass parser strips 7-bit ANSI CSI/OSC/DCS/APC/PM, **8-bit C1 control sequences** (`U+0080..=U+009F`, including `U+009B` CSI, `U+009D` **OSC 52 clipboard-hijack payloads**, `U+0090` DCS, and `U+009F` APC), and **Unicode `BiDi` Trojan-Source overrides & isolates** (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`) while preserving OSC-8 visible link text, Windows `CRLF`, and Arabic/CJK/emoji text.
  - Resolves `\r` line overwrites (including SGR-colored `\r`), `\x08` backspaces, `CSI K`/`CSI J` erasures, and multi-line cursor-up redraws (`CSI <n> A` / `CSI <n> F`) while protecting error and panic lines from log-spoofing erasure.
- **Progress-Bar & Spinner Collapsing:** Collapses both inline terminal redraws and newline-delimited CI progress output — Braille/Unicode spinners, alternating ASCII spinners (without corrupting Markdown lists or unified diffs), bracket/block progress bars, `git` percentage counters, and interleaved multi-layer `docker` download/extract streams.
- **Error-Aware Deduplication & Line Budgeting:**
  - Automatically detects Rust, Python, JavaScript/TypeScript, Go, C/C++, and generic errors, panics, tracebacks, compiler diagnostics, and test summaries.
  - Protects configurable `context_before` / `context_after` windows plus full contiguous stack frames and diagnostic blocks.
  - Collapses exact consecutive duplicates (capping runaway infinite-recursion stack overflows while keeping top & bottom frames), 2–4 line repeating cycles, structural/fuzzy timestamped bursts, and scattered non-error noise, with optional `--max-lines N` budgeting.
- **Hardened Secret Redaction (25+ Rules, Multi-Line/JSON PEM & PGP, Anti-Smuggling & Entropy):**
  - **25+ built-in high-signal rules:** OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), AWS Access/Secret/Session keys, Google API & OAuth (`AIza...`, `ya29...`), Azure Storage keys, DigitalOcean, GitHub (`ghp_...`, `github_pat_...`), GitLab, npm, PyPI, Crates.io, Hugging Face, Groq, Replicate, xAI, Perplexity, Stripe live/test/webhook secrets, Slack tokens & webhooks, Discord webhooks, SendGrid, Mailgun, JWTs, HTTP `Authorization` headers, database/URL embedded passwords, sensitive URL query parameters, and generic key/value/CLI-flag assignments.
  - **Multi-Line & JSON-Escaped PEM / PGP Private Keys:** Redacts complete and truncated multi-line PEM private keys (`RSA`, `EC`, `OPENSSH`, `DSA`, `ENCRYPTED`, `PKCS8`) and PGP private key blocks (`-----BEGIN PGP PRIVATE KEY BLOCK-----`), including single-line JSON-escaped `\n` and `\r\n` payloads inside structured JSON logs and MCP payloads.
  - **Zero-Width, `BiDi` & ANSI/C1 Secret-Smuggling Defense:** Detects and redacts credentials obfuscated with zero-width or invisible format characters (`U+200B..=U+200D`, `U+2060`, `U+FEFF`, `U+00AD`, `U+034F`), `BiDi` overrides, NUL bytes, inline ANSI/C1 SGR splits, or OSC-8 hyperlink targets.
  - **Smart Shannon Entropy Engine:** Flags unknown high-entropy base64/mixed and hexadecimal secrets while avoiding false positives on git commit SHAs, UUIDs, file paths, Cargo artifact hashes, SRI digests, qualified Rust/C++ symbols, and placeholders (`changeme`, `$VAR`, `your_api_key_here`).
  - **Flexible Styles & Customization:** Supports `labeled` (`[REDACTED:OPENAI_KEY]`), `indexed` (`[REDACTED:OPENAI_KEY#1]` — per-run correlation without leaking any digest), and `minimal` (`[REDACTED]`), plus repeatable `--custom-rule NAME=REGEX` and `--allowlist REGEX`.
- **Aegis Native Tabular Reports & Strict `--no-color` Discipline:** Aligned `AgentScrub Report` (`--stats`) and `AgentScrub Audit` (`agentscrub audit`) tables and sanitized/redacted CLI diagnostics apply restrained TTY accents only on interactive color terminals and automatically switch to pure plain text when piped, written to `-o`, or invoked with `--no-color`, `NO_COLOR`, or `TERM=dumb`.
- **Hardened Optional MCP Stdio Server (`agentscrub mcp`):** Spec-compliant JSON-RPC 2.0 MCP server gated behind the default `mcp` Cargo feature (compile with `--no-default-features` for a CLI-only binary), hardened against workspace symlink escapes, FIFOs/directories, and Windows/DOS reserved device paths (`CON`, `NUL`, `AUX`, `PRN`, `COM1..9`, `LPT1..9`, superscript `¹²³`, `C:NUL`, `CON:stream`, `\\.\`, `\\?\`, `\??\`).

---

### Installation

#### Install via Scoop (Windows — Recommended)

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/agentscrub
```

#### Prebuilt GitHub Releases (Linux, Windows, macOS)

Download standalone release archives — complete with `.sha256` sidecars, `SHA256SUMS.txt`, CycloneDX 1.5 SBOM, and GitHub SLSA Build Provenance attestations — from [GitHub Releases](https://github.com/byahmadammar/agentscrub/releases).

#### Build from source (full CLI + MCP server)

```bash
git clone https://github.com/byahmadammar/agentscrub.git
cd agentscrub
cargo install --path . --locked
```

#### Build minimal CLI-only binary (without MCP server)

```bash
cargo install --path . --locked --no-default-features
```

#### Release binary check

```bash
cargo build --release --locked
# Produces a ~2.7 MB standalone binary at target/release/agentscrub
```

---

### CLI Quick Start

#### 1. Pipe any noisy command directly

```bash
cargo test --color=always 2>&1 | agentscrub --stats
npm run build 2>&1 | agentscrub --preset aggressive --summary-footer
pytest -vv 2>&1 | agentscrub --max-lines 120 --stats --no-color
```

#### 2. Wrap a command cross-platform (`exec`) — preserves exit code!

Works identically on Linux, macOS, and Windows (merges `stdout` + `stderr` deadlock-free and exits with the child process's exit code):

```bash
agentscrub exec --stats -- cargo test --color=always
agentscrub exec --preset aggressive --max-lines 150 -- npm test
```

#### 3. Scrub files atomically and emit structured JSON

```bash
agentscrub build.log -o clean.log --stats
agentscrub build.log --json > scrubbed_report.json
agentscrub app.log --stats-json > clean.log 2> metrics.json
```

#### 4. Audit logs for leaked secrets in CI (`audit`)

Prints an aligned Aegis Native `Line / Rule / Placeholder` audit table (or `--json`), never echoes raw secret values, and exits with code `2` when `--fail-on-secrets` is set and secrets are detected:

```bash
agentscrub audit --fail-on-secrets build.log
agentscrub audit --no-color -o audit-report.txt build.log
cat transcript.log | agentscrub audit --json
```

#### 5. Custom redaction rules, allowlists, and correlation indices

```bash
cat deploy.log | agentscrub \
  --redact-style indexed \
  --custom-rule 'INTERNAL_TOKEN=ACME-[A-Z0-9]{16}' \
  --allowlist 'AKIAIOSFODNN7EXAMPLE' \
  --stats
```

#### Presets & Core Flags

| Flag / Option | Default | Description |
| --- | --- | --- |
| `-p, --preset <PRESET>` | `default` | `default`, `aggressive`, `conservative`, or `redact-only` |
| `-s, --stats` | `false` | Print Aegis Native tabular savings & redaction report to `stderr` |
| `--stats-json` | `false` | Print JSON metrics to `stderr` (keeps `stdout` clean) |
| `--json` | `false` | Print `{ "output", "stats", "findings" }` JSON to `stdout` |
| `--summary-footer` | `false` | Append compact `[AgentScrub: ...]` line to scrubbed output |
| `--no-color` | `false` | Disable TTY ANSI accents in `--stats`, `audit`, and diagnostics (also honors `NO_COLOR` & `TERM=dumb`) |
| `-o, --output <PATH>` | stdout | Atomically write scrubbed or audit output to file |
| `--max-lines <N>` | none | Enforce output line cap while prioritizing errors & summaries |
| `--context-before <N>` | `5` | Lines protected before each detected error/panic/failure |
| `--context-after <N>` | `10` | Lines protected after each detected error/panic/failure |
| `--redact-style <STYLE>` | `labeled` | `labeled`, `indexed`, or `minimal` |
| `--entropy-threshold <F>` | `4.5` | Shannon entropy threshold (bits/char, `2.0..=6.0`) |
| `--custom-rule <NAME=RE>` | none | Add custom redaction regex (repeatable) |
| `--allowlist <REGEX>` | none | Exempt matching tokens from redaction (repeatable) |
| `--token-estimator <MODE>` | `bpe-approx` | `bpe-approx` or `chars4` |
| `--no-ansi` / `--no-progress` / `--no-dedup` / `--no-fuzzy-dedup` / `--no-redact` / `--no-entropy` | `false` | Disable individual pipeline stages |

---

### MCP Stdio Server

AgentScrub ships an optional **Model Context Protocol (MCP)** JSON-RPC 2.0 stdio server (`agentscrub mcp`).

#### Client Configuration (Claude Desktop, Claude Code, Cursor, Antigravity, etc.)

```json
{
  "mcpServers": {
    "agentscrub": {
      "command": "agentscrub",
      "args": ["mcp"]
    }
  }
}
```

By default, `scrub_file` and `run_and_scrub` `cwd` are sandboxed to the server's current working directory — rejecting paths outside `--allow-root`, post-open symlink TOCTOU escapes, non-regular files (directories/FIFOs/devices), Win32 device namespaces (`\\.\`, `\\?\`, `\??\`), and Windows/DOS reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1..9`, `LPT1..9`, superscript `¹²³`, drive-prefixed `C:NUL`, and ADS `CON:stream`). Pass repeatable `--allow-root <DIR>` flags to authorize specific workspaces (or `--allow-any-root` to disable root sandboxing).

To opt in to the `run_and_scrub` command-execution tool (disabled by default for least-privilege safety):

```json
{
  "mcpServers": {
    "agentscrub": {
      "command": "agentscrub",
      "args": ["mcp", "--allow-exec", "--allow-root", "/path/to/workspace", "--preset", "default"]
    }
  }
}
```

#### Exposed MCP Tools

| Tool | Enabled By | Description |
| --- | --- | --- |
| `scrub_log` | Default | Compresses and redacts raw terminal log text; returns cleaned text + `structuredContent` stats & findings. |
| `scrub_file` | Default | Reads and scrubs a regular local log file within allowed `--allow-root` directories with device-path blocking and optional `tail_bytes` (defaults to 8 MiB, max 16 MiB) for huge CI logs. |
| `analyze_secrets` | Default | Audits log text for secrets, returning rule counts and 1-based line numbers without ever echoing raw secret values. |
| `run_and_scrub` | `--allow-exec` | Executes a program + explicit `args` array (no shell expansion, isolated null stdin, configurable `timeout_ms` and `max_output_bytes`), returning `exit_code`, scrubbed output, and stats. |

---

### Rust Library Usage

```rust
use agentscrub::{Preset, ScrubConfig, Scrubber};

fn main() -> Result<(), agentscrub::ScrubError> {
    let config = ScrubConfig::from_preset(Preset::Default);
    let scrubber = Scrubber::new(config)?;

    let raw_log = "\x1b[32mDownloading 50%\rDownloading 100%\x1b[0m\n\
                   OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n";

    let result = scrubber.scrub(raw_log);
    println!("{}", result.output);
    eprintln!("{}", result.stats.format_human());
    Ok(())
}
```

---

### Benchmarks

Measured with `cargo bench --bench scrub_bench` (Criterion, Rust 1.100.0 release build, Linux x86\_64) on realistic synthetic coding-agent logs mixing ANSI codes, `\r` progress redraws, Braille spinners, Docker layers, timestamped worker logs, Rust compiler diagnostics, and leaked credentials:

| Benchmark | Input Size | Mean Time | Throughput |
| --- | --- | --- | --- |
| Stage 1: ANSI & Inline Rewrites | 64 KiB | `658 µs` | **95.4 MiB/s** |
| Stage 2: Progress & Spinner Collapse | 64 KiB | `1.35 ms` | **46.5 MiB/s** |
| Stage 3: Error-Aware Deduplication | 64 KiB | `1.43 ms` | **43.9 MiB/s** |
| Stage 4: Regex + Entropy Redaction | 64 KiB | `735 µs` | **85.4 MiB/s** |
| Stage 5: BPE-Approx Token Estimator | 64 KiB | `149 µs` | **420.3 MiB/s** |
| **Full Pipeline (end-to-end)** | **10 KiB** | **`1.05 ms`** | **11.9 MiB/s** |
| **Full Pipeline (end-to-end)** | **100 KiB** | **`7.83 ms`** | **12.8 MiB/s** |
| **Full Pipeline (end-to-end)** | **1 MiB** | **`78.8 ms`** | **12.7 MiB/s** |

Throughput scales linearly O(n) from 10 KiB through 1 MiB.

---

### Development & Verification

```bash
# Format check
cargo fmt --all -- --check

# Strict Clippy (0 warnings with all features and minimal CLI-only build)
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings

# Full unit, integration (CLI + MCP stdio + security/UI), and doc test suites
cargo test --locked --all-targets
cargo test --locked --no-default-features
cargo test --locked --doc

# Documentation check
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features

# Criterion benchmarks
cargo bench --bench scrub_bench
```

### Security & Privacy Notes

- `AgentScrub` runs **100% locally** with zero network calls and `unsafe_code = "forbid"`.
- `analyze_secrets` / `agentscrub audit`, CLI error messages, MCP JSON-RPC/tool errors, and `RedactStyle::Indexed` never emit raw secret values or cryptographic digests of secrets.
- Strips 8-bit C1 controls (`U+0080..=U+009F`), OSC 52 clipboard hijacks, and Unicode `BiDi` Trojan-Source overrides, and detects zero-width/format-smuggled tokens and multi-line/JSON-escaped PEM & PGP private keys.
- MCP command execution (`run_and_scrub`) is disabled by default (`--allow-exec` required), and `scrub_file` / `cwd` enforce 16 MiB ceilings, regular-file checks, post-open symlink guards, and Windows/DOS device-path rejection.

### License

Licensed under the [MIT License](LICENSE).

---

<div dir="rtl">

## العربية

### لماذا AgentScrub؟

عند عمل وكلاء البرمجة بالذكاء الاصطناعي (مثل Claude Code وCodex وCursor وAider وAntigravity) وتشغيل أدوات مثل `cargo` و`npm` و`pytest` و`docker` و`git`، تواجه السجلات الخام للطرفية مشكلتين مكلفَتين:

1. **إهدار ضخم للتوكنات (Tokens):** رموز ألوان ANSI، وإعادة كتابة أشرطة التقدم عبر `\r`، والدوارات (Spinners)، وتحديثات طبقات Docker، وأسطر `INFO` المتكررة بتوقيتات مختلفة قد تضاعف حجم السجل **من 5 إلى 30 ضعفاً** قبل أن يصل الوكيل إلى رسالة الخطأ الفعلية.
2. **تسريب الأسرار وتمرير المحارف الخبيثة:** متغيرات البيئة وترويسات `Authorization` وروابط قواعد البيانات والمفاتيح الخاصة `PEM` و`PGP` (متعددة الأسطر أو المهربة بـ `\n` داخل JSON) ومفاتيح API المموهة بمحارف صفرية العرض أو `BiDi` قد تنتقل مباشرةً إلى سياق النموذج اللغوي أو سجلات المحادثة.

**AgentScrub** هي أداة سطر أوامر (CLI) مكتوبة بلغة **Rust** وتعمل عبر جميع الأنظمة (Linux وmacOS وWindows) مع **خادم MCP اختياري محصّن عبر `stdio`**، صُمّمت خصيصاً للعمل كطبقة تنظيف وضغط وحماية بين الطرفية ووكيل البرمجة.

---

### مثال عملي حقيقي وتقارير Aegis Native

عند تمرير سجل بناء صاخب مكوّن من **248 سطراً** عبر الأمر `agentscrub --stats --summary-footer`:

- **الأسطر:** من `248` إلى `15` سطراً (**توفير 94.0%**)
- **الحجم بالبايت:** من `21,524` إلى `701` بايت (**توفير 96.7%**)
- **التوكنات المقدّرة:** من `~9,908` إلى `~290` توكن (**توفير 97.1% — أي 9,618 توكن محفوظ!**)
- **تقارير جدولية متناسقة (`--stats` و`agentscrub audit`):** جداول **Aegis Native** واضحة ومحاذاة بدقة لتوفير التوكنات وتدقيق الأسرار (`Line / Rule / Placeholder`) مع تعطيل تلقائي للألوان عند التمرير عبر الأنابيب أو مع الخيار `--no-color` ومتغير `NO_COLOR`.

---

### المزايا الأساسية

- **تنظيف شامل لرموز ANSI وC1 وOSC 52 ومحارف `BiDi`:** إزالة دقيقة وآمنة مع UTF-8 (تحفظ النصوص العربية والرموز التعبيرية بالكامل) لجميع تسلسلات CSI وOSC وروابط OSC-8، وتسلسلات التحكم ثمانية البت **C1 (`U+0080..=U+009F`)** بما فيها هجمات اختطاف الحافظة **OSC 52**، ومحارف التوجيه الخادعة **`BiDi` Trojan-Source**، مع حماية أسطر الأخطاء والانهيارات من المسح الخادع عبر `\r` أو تحريك المؤشر لأعلى.
- **طيّ أشرطة التقدم والدوارات (Progress & Spinners):** دمج التحديثات المتتالية والمتداخلة — سواء عبر `\r` أو المفصولة بأسطر جديدة في بيئات CI — بما يشمل دوارات Braille/Unicode ودوارات ASCII المتناوبة، وأشرطة التقدم، وعدّادات `git`، وتحديثات طبقات `docker`.
- **إزالة التكرار الذكية مع حماية سياق الأخطاء:** رصد تلقائي لأخطاء وانهيارات وتتبعات المكدس في Rust وPython وJavaScript/TypeScript وGo وC/C++ مع حماية نافذة السياق (`context_before` / `context_after`) وميزانية الأسطر (`--max-lines`).
- **حجب متقدم للمفاتيح والأسرار ومكافحة التهريب المخفي:**
  - **أكثر من 25 قاعدة مدمجة + مفاتيح PEM وPGP:** حجب مفاتيح السحابة وواجهات الذكاء الاصطناعي ورموز JWT والمفاتيح الخاصة **PEM وPGP** (الكاملة أو المقتطعة، سواء كانت متعددة الأسطر أو مهربة بتسلسلات `\n` و`\r\n` داخل JSON).
  - **مكافحة تهريب الأسرار (Anti-Smuggling):** كشف وحجب الأسرار المموهة بمحارف صفرية العرض (`Zero-Width`) أو محارف `BiDi` أو بايتات `NUL` أو المقسّمة برموز تلوين ANSI/C1.
  - **محرك إنتروبيا شانون (Shannon Entropy)** مع أنماط حجب مرنة (`labeled` و`indexed` و`minimal`) وقواعد مخصصة (`--custom-rule`) وقوائم سماح (`--allowlist`).
- **خادم MCP محصّن عبر `stdio` (`agentscrub mcp`):** حماية مسارات العمل ضد الهروب عبر الروابط الرمزية (Symlink TOCTOU)، ورفض المجلدات والأنابيب `FIFO` ومسارات الأجهزة المحجوزة في Windows/DOS (`CON`, `NUL`, `AUX`, `PRN`, `COM1..9`, `LPT1..9`, `¹²³`, `C:NUL`, `CON:stream`, `\\.\`, `\\?\`, `\??\`) مع سقف 16 MiB وحجب تلقائي للأسرار في رسائل الخطأ.

---

### التثبيت والبناء

#### التثبيت عبر Scoop على Windows (موصى به)

</div>

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/agentscrub
```

<div dir="rtl">

#### التثبيت من المصدر (النسخة الكاملة مع CLI + خادم MCP)

</div>

```bash
git clone https://github.com/byahmadammar/agentscrub.git
cd agentscrub
cargo install --path . --locked
```

<div dir="rtl">

#### بناء نسخة سطر أوامر خفيفة بدون خادم MCP

</div>

```bash
cargo install --path . --locked --no-default-features
```

<div dir="rtl">

---

### أمثلة الاستخدام السريع (CLI)

#### 1. تمرير مخرجات أي أمر مباشرة عبر الأنابيب (Pipe)

</div>

```bash
cargo test --color=always 2>&1 | agentscrub --stats
npm run build 2>&1 | agentscrub --preset aggressive --summary-footer
pytest -vv 2>&1 | agentscrub --max-lines 120 --stats --no-color
```

<div dir="rtl">

#### 2. تغليف أي أمر عبر جميع الأنظمة مع الحفاظ على رمز الخروج (`exec`)

</div>

```bash
agentscrub exec --stats -- cargo test --color=always
agentscrub exec --preset aggressive --max-lines 150 -- npm test
```

<div dir="rtl">

#### 3. تدقيق السجلات بجدول Aegis Native في خطوط CI (`audit`)

يعرض جدولاً محاذىً للأعمدة (`Line / Rule / Placeholder`) دون طباعة أي قيمة سرية إطلاقاً، ويعيد رمز الخروج `2` عند تفعيل `--fail-on-secrets` واكتشاف أي سر:

</div>

```bash
agentscrub audit --fail-on-secrets build.log
agentscrub audit --no-color -o audit-report.txt build.log
cat transcript.log | agentscrub audit --json
```

<div dir="rtl">

#### 4. استخدام قواعد حجب مخصصة وقائمة سماح ونمط الفهرسة (`indexed`)

</div>

```bash
cat deploy.log | agentscrub \
  --redact-style indexed \
  --custom-rule 'INTERNAL_TOKEN=ACME-[A-Z0-9]{16}' \
  --allowlist 'AKIAIOSFODNN7EXAMPLE' \
  --stats
```

<div dir="rtl">

---

### إعداد خادم MCP عبر `stdio`

أضف الإعداد التالي إلى ملف إعدادات MCP في Claude Desktop أو Claude Code أو Cursor أو Antigravity أو أي عميل MCP متوافق:

</div>

```json
{
  "mcpServers": {
    "agentscrub": {
      "command": "agentscrub",
      "args": ["mcp"]
    }
  }
}
```

<div dir="rtl">

| الأداة (MCP Tool) | التفعيل | الوصف |
| --- | --- | --- |
| `scrub_log` | افتراضي | ضغط وتنظيف وحجب الأسرار في نص سجل طرفية خام مع إعادة إحصاءات التوكنات الموفّرة. |
| `scrub_file` | افتراضي | قراءة وتنظيف ملف سجل محلي منتظم داخل المسارات المسموحة مع حماية مسارات الأجهزة ودعم `tail_bytes` (حتى 16 MiB). |
| `analyze_secrets` | افتراضي | تدقيق النص بحثاً عن الأسرار وإرجاع الفئات وأرقام الأسطر فقط دون كشف أي قيمة سرية. |
| `run_and_scrub` | `--allow-exec` | تشغيل برنامج بمعاملات صريحة (دون توسيع Shell) وإعادة رمز الخروج والمخرجات النظيفة. |

---

### نتائج اختبارات الأداء الفعلية (Benchmarks)

تم القياس عبر `cargo bench --bench scrub_bench` باستخدام Criterion على سجلات بناء واقعية صاخبة (بناء Release بلغة Rust 1.100.0):

| الاختبار | حجم المدخلات | متوسط الزمن | الإنتاجية (Throughput) |
| --- | --- | --- | --- |
| المرحلة 1: إزالة ANSI وإعادة كتابة الطرفية | 64 KiB | `658 µs` | **95.4 MiB/s** |
| المرحلة 2: طيّ أشرطة التقدم والدوارات | 64 KiB | `1.35 ms` | **46.5 MiB/s** |
| المرحلة 3: إزالة التكرار مع حماية الأخطاء | 64 KiB | `1.43 ms` | **43.9 MiB/s** |
| المرحلة 4: حجب الأسرار (Regex + إنتروبيا) | 64 KiB | `735 µs` | **85.4 MiB/s** |
| المرحلة 5: تقدير التوكنات (`bpe-approx`) | 64 KiB | `149 µs` | **420.3 MiB/s** |
| **خط المعالجة الكامل** | **10 KiB** | **`1.05 ms`** | **11.9 MiB/s** |
| **خط المعالجة الكامل** | **100 KiB** | **`7.83 ms`** | **12.8 MiB/s** |
| **خط المعالجة الكامل** | **1 MiB** | **`78.8 ms`** | **12.7 MiB/s** |

---

### الاختبار والتطوير والترخيص

- يعمل `AgentScrub` **محلياً بالكامل (100% Offline)** دون أي اتصالات شبكية، وبمنع صارم لاستخدام الكود غير الآمن (`unsafe_code = "forbid"`).
- يجتاز جميع اختبارات الوحدة والتكامل (CLI + MCP + التحصينات الأمنية) والتوثيق و`cargo clippy --locked --all-targets --all-features -- -D warnings` بـ **0 تحذيرات**.
- مرخّص بموجب [رخصة MIT](LICENSE).

</div>
