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
2. **Accidental secret leakage:** Environment dumps, curl debug headers, database URLs, JWTs, cloud credentials, and API keys printed to `stdout`/`stderr` end up inside LLM prompts and agent transcripts.

**AgentScrub** is a fast, zero-runtime-dependency, cross-platform Rust CLI and optional **MCP (Model Context Protocol) stdio server** built specifically to sit between terminal tools and coding agents.

---

### Real-World Example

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

**Report printed to stderr (never pollutes piped stdout):**

```text
AgentScrub Report
  ──────────────────────────────────────────────────────
  Metric           Input        Output         Saved   Savings
  Lines:             248  ->        15          -233     94.0%
  Bytes:          21,524  ->       701       -20,823     96.7%
  Tokens~:         9,908  ->       290        -9,618     97.1%
  ──────────────────────────────────────────────────────
  Stages:   ANSI 604  ·  Progress 139  ·  Dedup 194  ·  ErrorCtx 10
  Secrets:  2 redacted  (OPENAI_KEY=1, URL_CREDENTIALS=1)
  Elapsed:  0.84 ms  ·  estimator: bpe-approx
```

---

### Pipeline Architecture

```mermaid
flowchart LR
    A["Raw Terminal Log<br/>(stdin / files / exec / MCP)"] --> B["Stage 1: ANSI & Virtual Terminal<br/>Strip CSI/OSC/DCS + resolve \\r & cursor-up"]
    B --> C["Stage 2: Progress & Spinners<br/>Collapse Braille/ASCII spinners, bars, Docker & git streams"]
    C --> D["Stage 3: Error-Aware Dedup<br/>Protect errors & stack traces; collapse exact, fuzzy & cyclic noise"]
    D --> E["Stage 4: Secret Redaction<br/>25+ regex rules + custom rules + Shannon entropy"]
    E --> F["Stage 5: Token & Stats Report<br/>BPE-approx / chars4 savings + clean output"]
```

---

### Key Features

- **Full ANSI & Virtual Terminal Normalization:** UTF-8-safe single-pass parser strips CSI, OSC (including OSC-8 hyperlinks while preserving visible text), DCS/APC/PM, 2-byte ESC, and UTF-8 C1 CSI (`U+009B`), while resolving `\r` line overwrites, `\x08` backspaces, `CSI K`/`CSI J` erasures, and multi-line cursor-up redraws (`CSI <n> A` / `CSI <n> F`). Preserves Windows `CRLF` and Unicode/Arabic/emoji text cleanly.
- **Progress-Bar & Spinner Collapsing:** Collapses both inline terminal redraws and newline-delimited CI progress output — Braille/Unicode spinners, alternating ASCII spinners (without corrupting Markdown lists or unified diffs), bracket/block progress bars, `git` percentage counters, and interleaved multi-layer `docker` download/extract streams.
- **Error-Aware Deduplication & Line Budgeting:**
  - Automatically detects Rust, Python, JavaScript/TypeScript, Go, C/C++, and generic errors, panics, tracebacks, compiler diagnostics, and test summaries.
  - Protects configurable `context_before` / `context_after` windows plus full contiguous stack frames and diagnostic blocks.
  - Collapses exact consecutive duplicates (even capping runaway infinite-recursion stack overflows while keeping top & bottom frames), 2–4 line repeating cycles, structural/fuzzy timestamped bursts, and scattered non-error noise.
  - Optional `--max-lines N` budget prioritizes protected error context and final summaries over middle boilerplate.
- **Comprehensive Regex + Shannon Entropy Secret Redaction:**
  - **25+ built-in high-signal rules:** OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), AWS Access/Secret/Session keys, Google API & OAuth (`AIza...`, `ya29...`), Azure Storage keys, DigitalOcean, GitHub (`ghp_...`, `github_pat_...`), GitLab, npm, PyPI, Crates.io, Hugging Face, Groq, Replicate, xAI, Perplexity, Stripe live/test/webhook secrets, Slack tokens & webhooks, Discord webhooks, SendGrid, Mailgun, JWTs, multi-line PEM private keys, HTTP `Authorization` headers, database/URL embedded passwords, sensitive URL query parameters, and generic key/value/CLI-flag assignments.
  - **Smart Shannon Entropy Engine:** Flags unknown high-entropy base64/mixed and hexadecimal secrets while avoiding false positives on git commit SHAs, UUIDs, file paths, Cargo artifact hashes, SRI digests, qualified Rust/C++ symbols, and obvious placeholders (`changeme`, `$VAR`, `your_api_key_here`).
  - **Flexible Styles & Customization:** Supports `labeled` (`[REDACTED:OPENAI_KEY]`), `indexed` (`[REDACTED:OPENAI_KEY#1]` — per-run correlation without leaking any digest), and `minimal` (`[REDACTED]`), plus repeatable `--custom-rule NAME=REGEX` and `--allowlist REGEX`.
- **Token Savings Estimator:** Built-in BPE-aware heuristic (`bpe-approx`, accurately accounting for ANSI overhead, 3-digit chunking, and multi-byte Unicode scripts) plus classic `chars4` baseline.
- **Optional MCP Stdio Server:** Spec-compliant JSON-RPC 2.0 MCP server (`agentscrub mcp`) gated behind the default `mcp` Cargo feature (compile with `--no-default-features` for a minimal CLI-only binary). Command execution (`run_and_scrub`) is strictly opt-in via `--allow-exec`.

---

### Installation

#### Build from source (full CLI + MCP server)

```bash
git clone https://github.com/byahmadammar/agentscrub.git
cd agentscrub
cargo install --path .
```

#### Build minimal CLI-only binary (without MCP server)

```bash
cargo install --path . --no-default-features
```

#### Release binary check

```bash
cargo build --release
# Produces a ~2.7 MB standalone binary at target/release/agentscrub
```

---

### CLI Quick Start

#### 1. Pipe any noisy command directly

```bash
cargo test --color=always 2>&1 | agentscrub --stats
npm run build 2>&1 | agentscrub --preset aggressive --summary-footer
pytest -vv 2>&1 | agentscrub --max-lines 120 --stats
```

#### 2. Wrap a command cross-platform (`exec`) — preserves exit code!

Works identically on Linux, macOS, and Windows (merges `stdout` + `stderr` deadlock-free and exits with the child process's exit code):

```bash
agentscrub exec --stats -- cargo test --color=always
agentscrub exec --preset aggressive --max-lines 150 -- npm test
```

#### 3. Scrub files and emit structured JSON

```bash
agentscrub build.log -o clean.log --stats
agentscrub build.log --json > scrubbed_report.json
agentscrub app.log --stats-json > clean.log 2> metrics.json
```

#### 4. Audit logs for leaked secrets in CI (`audit`)

Never prints raw secret values; exits with code `2` when `--fail-on-secrets` is set and secrets are detected:

```bash
agentscrub audit --fail-on-secrets build.log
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
| `-s, --stats` | `false` | Print tabular savings & redaction report to `stderr` |
| `--stats-json` | `false` | Print JSON metrics to `stderr` (keeps `stdout` clean) |
| `--json` | `false` | Print `{ "output", "stats", "findings" }` JSON to `stdout` |
| `--summary-footer` | `false` | Append compact `[AgentScrub: ...]` line to scrubbed output |
| `--no-color` | `false` | Disable TTY ANSI accents in reports and diagnostics (also honors `NO_COLOR`) |
| `-o, --output <PATH>` | stdout | Write scrubbed output to file |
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

By default, `scrub_file` and `run_and_scrub` `cwd` are sandboxed to the server's current working directory (rejecting paths and symlink escapes outside the workspace). Pass repeatable `--allow-root <DIR>` flags to grant access to specific workspace directories (or `--allow-any-root` to disable root sandboxing).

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
| `scrub_file` | Default | Reads and scrubs a local log file within allowed `--allow-root` directories with optional `tail_bytes` (defaults to 8 MiB, max 16 MiB) for huge CI logs. |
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
cargo fmt --check

# Strict Clippy (0 warnings with all features and minimal CLI-only build)
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings

# Full unit, integration (CLI + MCP stdio), and doc test suites
cargo test --all-features
cargo test --no-default-features

# Documentation check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Criterion benchmarks
cargo bench --bench scrub_bench
```

### Security & Privacy Notes

- `AgentScrub` runs **100% locally** with zero network calls and `unsafe_code = "forbid"`.
- `analyze_secrets` / `agentscrub audit` and `RedactStyle::Indexed` never emit raw secret values or cryptographic digests of secrets.
- MCP command execution (`run_and_scrub`) is disabled by default and requires explicit `--allow-exec`.

### License

Licensed under the [MIT License](LICENSE).

---

<div dir="rtl">

## العربية

### لماذا AgentScrub؟

عند عمل وكلاء البرمجة بالذكاء الاصطناعي (مثل Claude Code وCodex وCursor وAider وAntigravity) وتشغيل أدوات مثل `cargo` و`npm` و`pytest` و`docker` و`git`، تواجه السجلات الخام للطرفية مشكلتين مكلفَتين:

1. **إهدار ضخم للتوكنات (Tokens):** رموز ألوان ANSI، وإعادة كتابة أشرطة التقدم عبر `\r`، والدوارات (Spinners)، وتحديثات طبقات Docker، وأسطر `INFO` المتكررة بتوقيتات مختلفة قد تضاعف حجم السجل **من 5 إلى 30 ضعفاً** قبل أن يصل الوكيل إلى رسالة الخطأ الفعلية.
2. **تسريب غير مقصود للأسرار والمفاتيح:** متغيرات البيئة وترويسات `Authorization` وروابط قواعد البيانات ومفاتيح API ورموز JWT التي تظهر في مخرجات الأوامر قد تنتقل مباشرةً إلى سياق النموذج اللغوي أو سجلات المحادثة.

**AgentScrub** هي أداة سطر أوامر (CLI) مكتوبة بلغة **Rust** وتعمل عبر جميع الأنظمة (Linux وmacOS وWindows) مع **خادم MCP اختياري عبر `stdio`**، صُمّمت خصيصاً للعمل كطبقة تنظيف وضغط وحماية بين الطرفية ووكيل البرمجة.

---

### مثال عملي حقيقي

عند تمرير سجل بناء صاخب مكوّن من **248 سطراً** (يحتوي على 100 تحديث شريط تقدم عبر `\r`، و40 سطراً لدوار Braille، و200 سطر متكرر بتوقيتات مختلفة، و604 رموز ANSI، ومفتاح OpenAI، وكلمة مرور داخل رابط PostgreSQL، وخطأ مترجم Rust) عبر الأمر `agentscrub --stats --summary-footer`:

- **الأسطر:** من `248` إلى `15` سطراً (**توفير 94.0%**)
- **الحجم بالبايت:** من `21,524` إلى `701` بايت (**توفير 96.7%**)
- **التوكنات المقدّرة:** من `~9,908` إلى `~290` توكن (**توفير 97.1% — أي 9,618 توكن محفوظ!**)
- **الأسرار المحجوبة:** حجب مفتاح `OPENAI_KEY` وكلمة مرور `URL_CREDENTIALS` مع الإبقاء على اسم المتغير والمضيف واضحَين للوكيل.
- **سياق الخطأ:** الحفاظ الكامل على خطأ `error[E0382]` والأسطر المحيطة به ورسائل التشخيص دون أي فقدان.

---

### المزايا الأساسية

- **تنظيف شامل لرموز ANSI ومحاكاة الطرفية:** إزالة دقيقة وآمنة مع UTF-8 (تحفظ النصوص العربية والرموز التعبيرية بالكامل) لجميع تسلسلات CSI وOSC (بما في ذلك روابط OSC-8 مع إبقاء النص الظاهر) وDCS وC1 CSI، مع معالجة إعادة الكتابة عبر `\r` والحذف عبر `\x08` وتحديثات الأسطر المتعددة عبر تحريك المؤشر لأعلى (`CSI A` / `CSI F`).
- **طيّ أشرطة التقدم والدوارات (Progress & Spinners):** دمج التحديثات المتتالية والمتداخلة — سواء عبر `\r` أو المفصولة بأسطر جديدة في بيئات CI — بما يشمل دوارات Braille/Unicode ودوارات ASCII المتناوبة (دون المساس بقوائم Markdown أو فروقات `git diff`)، وأشرطة التقدم، وعدّادات النسب المئوية في `git`، وتحديثات طبقات `docker` المتداخلة.
- **إزالة التكرار الذكية مع حماية سياق الأخطاء:**
  - رصد تلقائي لأخطاء وانهيارات وتتبعات المكدس (Stack Traces) في Rust وPython وJavaScript/TypeScript وGo وC/C++ والملخصات النهائية للاختبارات.
  - حماية نافذة سياق قابلة للتخصيص قبل الخطأ (`context_before`) وبعده (`context_after`) مع كامل كتلة التشخيص أو تتبع المكدس.
  - طيّ الأسطر المتطابقة المتتالية، والدورات المتكررة من سطرين إلى 4 أسطر، والأسطر المتشابهة بنيوياً (بعد تطبيع التوقيتات والأرقام وUUIDs)، وتحديد سقف للتكرارات المتفرقة غير المهمة، مع دعم ميزانية قصوى للأسطر (`--max-lines`) تُعطي الأولوية دائماً للأخطاء والملخصات.
- **حجب شامل للمفاتيح والأسرار (Regex + إنتروبيا شانون):**
  - **أكثر من 25 قاعدة مدمجة دقيقة:** مفاتيح OpenAI وAnthropic وAWS وGoogle Cloud/Firebase وAzure وDigitalOcean وGitHub وGitLab وnpm وPyPI وCrates.io وHugging Face وGroq وReplicate وxAI وPerplexity وStripe وSlack وDiscord وSendGrid وMailgun ورموز JWT والمفاتيح الخاصة PEM متعددة الأسطر وترويسات `Authorization` وكلمات المرور في روابط قواعد البيانات ومعاملات الاستعلام الحساسة وتعيينات المتغيرات وملفات JSON/YAML وخيارات سطر الأوامر.
  - **محرك إنتروبيا شانون (Shannon Entropy):** يلتقط الأسرار المجهولة عالية الإنتروبيا مع تقليل الإنذارات الكاذبة إلى الحد الأدنى عبر استثناء بصمات `git commit` ومعرّفات UUID ومسارات الملفات وبصمات الحزم والرموز البرمجية والقيم الافتراضية الواضحة (`changeme`، `$VAR`، وغيرها).
  - **أنماط حجب مرنة وتخصيص كامل:** يدعم النمط المُسمّى (`[REDACTED:OPENAI_KEY]`)، والنمط المُفهرس (`[REDACTED:OPENAI_KEY#1]` لربط تكرار نفس السر داخل التشغيل دون تسريب أي بصمة تشفيرية)، والنمط المختصر (`[REDACTED]`)، إضافةً إلى قواعد مخصصة (`--custom-rule`) وقوائم سماح (`--allowlist`).
- **تقرير التوكنات الموفَّرة:** محرّك تقدير توكنات متوافق مع سلوك BPE (`bpe-approx`) يراعي تكلفة رموز ANSI والأرقام واللغات غير اللاتينية (مثل العربية)، مع خيار `chars4` الكلاسيكي، وإخراج تقارير بشرية أو JSON عبر `stderr` أو `stdout`.
- **خادم MCP اختياري عبر `stdio`:** خادم متوافق مع مواصفات Model Context Protocol JSON-RPC 2.0 مفعّل افتراضياً عبر الميزة الاختيارية `mcp` (ويمكن الاستغناء عنه عند البناء عبر `--no-default-features`).

---

### التثبيت والبناء

#### التثبيت من المصدر (النسخة الكاملة مع CLI + خادم MCP)

</div>

```bash
git clone https://github.com/byahmadammar/agentscrub.git
cd agentscrub
cargo install --path .
```

<div dir="rtl">

#### بناء نسخة سطر أوامر خفيفة بدون خادم MCP

</div>

```bash
cargo install --path . --no-default-features
```

<div dir="rtl">

---

### أمثلة الاستخدام السريع (CLI)

#### 1. تمرير مخرجات أي أمر مباشرة عبر الأنابيب (Pipe)

</div>

```bash
cargo test --color=always 2>&1 | agentscrub --stats
npm run build 2>&1 | agentscrub --preset aggressive --summary-footer
pytest -vv 2>&1 | agentscrub --max-lines 120 --stats
```

<div dir="rtl">

#### 2. تغليف أي أمر عبر جميع الأنظمة مع الحفاظ على رمز الخروج (`exec`)

</div>

```bash
agentscrub exec --stats -- cargo test --color=always
agentscrub exec --preset aggressive --max-lines 150 -- npm test
```

<div dir="rtl">

#### 3. فحص السجلات بحثاً عن الأسرار المسرَّبة في خطوط CI (`audit`)

لا يطبع القيم السرية إطلاقاً، ويعيد رمز الخروج `2` عند تفعيل `--fail-on-secrets` واكتشاف أي سر:

</div>

```bash
agentscrub audit --fail-on-secrets build.log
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

أضف الإعداد التالي إلى ملف إعدادات MCP في Claude Desktop أو Claude Code أو Cursor أو أي عميل MCP متوافق:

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
| `scrub_file` | افتراضي | قراءة وتنظيف ملف سجل محلي مع دعم `tail_bytes` لقراءة نهاية الملفات الضخمة بأمان. |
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
- يجتاز جميع اختبارات الوحدة والتكامل (CLI + MCP) والتوثيق و`cargo clippy --all-targets --all-features -- -D warnings` بـ **0 تحذيرات**.
- مرخّص بموجب [رخصة MIT](LICENSE).

</div>
