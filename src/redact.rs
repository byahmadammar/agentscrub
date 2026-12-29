//! Comprehensive regex and Shannon-entropy secret redaction engine.
//!
//! Redacts API keys, cloud credentials, AI provider keys, VCS/package tokens, JWTs, PEM private
//! keys, HTTP `Authorization` headers, database URL passwords, sensitive query parameters,
//! generic secret assignments, custom user regexes, and high-entropy secrets while minimizing
//! false positives on file paths, UUIDs, git SHAs, digests, and code identifiers.

use crate::config::{RedactStyle, ScrubConfig, ScrubError};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

/// A single redacted secret occurrence (intentionally omits the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretFinding {
    /// Name of the rule that triggered (e.g., `OPENAI_KEY`, `HIGH_ENTROPY_SECRET`).
    pub rule: String,
    /// 1-based line number where the secret started.
    pub line: usize,
    /// Replacement placeholder inserted into the log.
    pub placeholder: String,
}

/// Output of the secret redaction stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactOutput {
    /// Scrubbed text with secrets replaced by placeholders.
    pub text: String,
    /// Total number of secret occurrences redacted.
    pub total_redactions: usize,
    /// Counts of redacted secrets grouped by rule name.
    pub redactions_by_rule: BTreeMap<String, usize>,
    /// Detailed findings (rule, 1-based line number, placeholder) without raw secret text.
    pub findings: Vec<SecretFinding>,
}

/// Compiled redaction engine reusable across multiple log inputs.
#[derive(Debug, Clone)]
pub struct Redactor {
    redact_secrets: bool,
    redact_entropy: bool,
    entropy_threshold: f64,
    hex_entropy_threshold: f64,
    min_entropy_length: usize,
    style: RedactStyle,
    custom_rules: Vec<CompiledCustomRule>,
    allowlist: Vec<Regex>,
}

#[derive(Debug, Clone)]
struct CompiledCustomRule {
    name: String,
    regex: Regex,
}

struct BuiltinRule {
    name: &'static str,
    regex: Regex,
    /// If `Some(g)`, only capture group `g` is replaced (keeping prefix/suffix intact).
    /// If `None`, the entire match (group 0) is replaced.
    secret_group: Option<usize>,
    /// If `true`, skip obvious placeholder values like `changeme`, `$VAR`, `example`.
    skip_placeholders: bool,
}

static BUILTIN_RULES: LazyLock<Vec<BuiltinRule>> = LazyLock::new(|| {
    let defs: &[(&str, &str, Option<usize>, bool)] = &[
        // 1. Multi-line PEM, PGP & PuTTY private keys (complete, head-truncated, or tail-truncated)
        (
            "PRIVATE_KEY",
            r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----|(?:\r?\n|(?:\\r)?\\n)(?:[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{2,15}={1,2}|=[A-Za-z0-9+/]{4}|(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\r\n\\]+)(?:(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*)*(?:\r?\n|(?:\\r)?\\n)[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{2,15}={1,2}|=[A-Za-z0-9+/]{4}|(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\r\n\\]+))*))",
            None,
            false,
        ),
        (
            "PRIVATE_KEY",
            r"(?:[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{2,15}={1,2}|=[A-Za-z0-9+/]{4})(?:\r?\n|(?:\\r)?\\n))+(?:[ \t]*[A-Za-z0-9+/=]{2,80}(?:\r?\n|(?:\\r)?\\n))?[ \t]*-----END (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----",
            None,
            false,
        ),
        (
            "PUTTY_PRIVATE_KEY",
            r"PuTTY-User-Key-File-\d+:\s*[^\r\n]+(?:\r?\n(?:(?:Encryption|Comment|Public-Lines|Private-Lines|Key-Derivation|Argon2-[A-Za-z]+):[^\r\n]*|[A-Za-z0-9+/=]{1,80}))*\r?\n(?:Private-MAC|Private-Hash):\s*[0-9a-fA-F]+",
            None,
            false,
        ),
        (
            "PUTTY_PRIVATE_KEY",
            r"PuTTY-User-Key-File-\d+:\s*[^\r\n]+(?:\r?\n(?:(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-[A-Za-z]+):[^\r\n]*|[A-Za-z0-9+/=]{1,80}))*\r?\nPrivate-Lines:\s*\d+(?:\r?\n(?:[A-Za-z0-9+/=]{16,80}|[A-Za-z0-9+/]{2,79}={1,2}))+",
            None,
            false,
        ),
        (
            "PUTTY_PRIVATE_KEY",
            r"PuTTY-User-Key-File-\d+:\s*[^\r\n]+(?:\r?\n(?:(?:Encryption|Comment|Public-Lines|Private-Lines|Key-Derivation|Argon2-[A-Za-z]+|Private-MAC|Private-Hash):[^\r\n]*|[A-Za-z0-9+/=]{16,80}))+",
            None,
            false,
        ),
        (
            "PUTTY_PRIVATE_KEY",
            r"(?:[ \t]*Private-Lines:\s*\d+\r?\n)?(?:[ \t]*[A-Za-z0-9+/=]{16,80}\r?\n)+(?:[ \t]*[A-Za-z0-9+/=]{2,80}\r?\n)?[ \t]*(?:Private-MAC|Private-Hash):\s*[0-9a-fA-F]{32,}",
            None,
            false,
        ),
        // 2. AI / LLM provider API keys (Anthropic & OpenRouter before OpenAI due to `sk-` prefix)
        (
            "ANTHROPIC_KEY",
            r"\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_\-]{20,}\b",
            None,
            false,
        ),
        (
            "OPENROUTER_KEY",
            r"\bsk-or-v1-[0-9a-fA-F]{64}\b",
            None,
            false,
        ),
        (
            "OPENAI_KEY",
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}\b",
            None,
            false,
        ),
        ("HUGGINGFACE_TOKEN", r"\bhf_[A-Za-z0-9]{24,}\b", None, false),
        ("GROQ_KEY", r"\bgsk_[A-Za-z0-9]{24,}\b", None, false),
        ("REPLICATE_TOKEN", r"\br8_[A-Za-z0-9]{24,}\b", None, false),
        ("XAI_KEY", r"\bxai-[A-Za-z0-9]{24,}\b", None, false),
        ("PERPLEXITY_KEY", r"\bpplx-[A-Za-z0-9]{24,}\b", None, false),
        // 3. Cloud & infrastructure providers (AWS, GCP, Azure, DO, Cloudflare, Supabase, Vault, Databricks, Grafana)
        (
            "AWS_ACCESS_KEY",
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b",
            None,
            false,
        ),
        (
            "AWS_SECRET_KEY",
            r#"(?i)['"]?\b(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key|secret[_-]?access[_-]?key)\b['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})(?:['"]|[^A-Za-z0-9/+=]|$)"#,
            Some(1),
            true,
        ),
        (
            "AWS_SESSION_TOKEN",
            r#"(?i)['"]?\b(?:aws[_-]?session[_-]?token|x-amz-security-token)\b['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+=]{60,})['"]?"#,
            Some(1),
            true,
        ),
        ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z\-_]{35}\b", None, false),
        (
            "GOOGLE_OAUTH_TOKEN",
            r"\bya29\.[0-9A-Za-z\-_]{20,}\b",
            None,
            false,
        ),
        (
            "AZURE_STORAGE_KEY",
            r"(?i)(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/=]{32,})",
            Some(1),
            true,
        ),
        (
            "DIGITALOCEAN_TOKEN",
            r"\bdo[por]_v1_[0-9a-f]{64}\b",
            None,
            false,
        ),
        (
            "CLOUDFLARE_KEY",
            r"\bv1\.0-[0-9a-fA-F]{24}-[0-9a-fA-F]{32,}\b",
            None,
            false,
        ),
        (
            "SUPABASE_TOKEN",
            r"\bsbp_(?:v\d+_)?[A-Za-z0-9]{24,}\b",
            None,
            false,
        ),
        (
            "VAULT_TOKEN",
            r"\bhv[sb]\.[A-Za-z0-9_-]{24,}(?:\.[A-Za-z0-9_-]+)?\b",
            None,
            false,
        ),
        (
            "DATABRICKS_TOKEN",
            r"\bdapi[0-9a-fA-F]{32}(?:-\d+)?\b",
            None,
            false,
        ),
        (
            "GRAFANA_TOKEN",
            r"\bglsa_[A-Za-z0-9]{20,}(?:_[0-9a-fA-F]{6,16})?\b",
            None,
            false,
        ),
        // 4. VCS & package registries (GitHub, GitLab, npm, PyPI, Crates.io, Docker Hub)
        (
            "GITHUB_TOKEN",
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b",
            None,
            false,
        ),
        (
            "GITLAB_TOKEN",
            r"\bgl(?:pat|dt|rt|oas|ft)-[A-Za-z0-9\-_]{20,}\b",
            None,
            false,
        ),
        ("NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b", None, false),
        (
            "PYPI_TOKEN",
            r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{30,}\b",
            None,
            false,
        ),
        ("CRATES_IO_TOKEN", r"\bcio[A-Za-z0-9]{32}\b", None, false),
        (
            "DOCKERHUB_TOKEN",
            r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b",
            None,
            false,
        ),
        // 5. Payments, messaging & SaaS (Stripe, Slack, Discord, Telegram, Twilio, Shopify, Notion, Linear, Postman, SendGrid, Mailgun)
        (
            "STRIPE_KEY",
            r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b",
            None,
            false,
        ),
        (
            "STRIPE_WEBHOOK_SECRET",
            r"\bwhsec_[0-9A-Za-z]{24,}\b",
            None,
            false,
        ),
        (
            "SLACK_TOKEN",
            r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b",
            None,
            false,
        ),
        (
            "SLACK_WEBHOOK",
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
            None,
            false,
        ),
        (
            "DISCORD_WEBHOOK",
            r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
            None,
            false,
        ),
        (
            "DISCORD_BOT_TOKEN",
            r"\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b",
            None,
            false,
        ),
        (
            "TELEGRAM_BOT_TOKEN",
            r"\b\d{8,12}:AA[A-Za-z0-9_-]{31,}\b",
            None,
            false,
        ),
        ("TWILIO_API_KEY", r"\bSK[0-9a-fA-F]{32}\b", None, false),
        (
            "SHOPIFY_TOKEN",
            r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32,}\b",
            None,
            false,
        ),
        (
            "NOTION_TOKEN",
            r"\b(?:ntn_[A-Za-z0-9]{36,}|secret_[A-Za-z0-9]{40,48})\b",
            None,
            false,
        ),
        (
            "LINEAR_API_KEY",
            r"\blin_api_[A-Za-z0-9]{32,}\b",
            None,
            false,
        ),
        (
            "POSTMAN_API_KEY",
            r"\bPMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{24,}\b",
            None,
            false,
        ),
        (
            "SENDGRID_KEY",
            r"\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b",
            None,
            false,
        ),
        ("MAILGUN_KEY", r"\bkey-[0-9a-zA-Z]{32}\b", None, false),
        // 6. JWT / JWE tokens (including 5-part JWEs, compact short-payload JWTs, and unsigned alg=none JWTs) & bcrypt hashes
        (
            "JWT_TOKEN",
            r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
            None,
            false,
        ),
        (
            "JWT_TOKEN",
            r"\beyJ[A-Za-z0-9_\-]{4,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{8,}\b|\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{10,}\.",
            None,
            false,
        ),
        (
            "BCRYPT_HASH",
            r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}",
            None,
            false,
        ),
        // 7. Database & URL embedded passwords (preserves protocol, optional user, and host)
        (
            "URL_CREDENTIALS",
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?|ftp|sftp)://[^:\s/@]*:([^\s/]{3,})@",
            Some(1),
            true,
        ),
        // 8. CLI basic-auth credentials (`curl -u user:pass` / `curl --user user:pass`, never crossing shell `;`, `|`, `&`)
        (
            "CURL_CREDENTIALS",
            r#"(?i)\bcurl\b[^\r\n;|&]*?\s(?:-u|--user)(?:=|\s+)['"]?[^:\s'";|&]+:([^\s'";|&]{3,})['"]?"#,
            Some(1),
            true,
        ),
        // 9. HTTP Authorization headers
        (
            "AUTH_HEADER",
            r#"(?i)["']?\bAuthorization["']?\s*:\s*["']?(?:Bearer|Basic|Token|ApiKey|Digest)\s+([^\s"',;}\]]{8,})"#,
            Some(1),
            true,
        ),
        // 10. Sensitive URL query parameters
        (
            "QUERY_SECRET",
            r"(?i)[?&](?:api_?key|access_?token|auth_?token|token|secret|password|passwd|sig|signature|x-amz-signature|x-amz-security-token|client_secret)=([^&\s#]{8,})",
            Some(1),
            true,
        ),
    ];

    defs.iter()
        .map(
            |&(name, pat, secret_group, skip_placeholders)| BuiltinRule {
                name,
                regex: Regex::new(pat)
                    .unwrap_or_else(|e| panic!("invalid builtin regex {name}: {e}")),
                secret_group,
                skip_placeholders,
            },
        )
        .collect()
});

static COOKIE_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)(?:^|[{\s,"'>])["']?(Set-Cookie|Cookie)["']?\s*:\s*["']?([^\r\n"'}]+)"#)
        .expect("valid cookie header regex")
});

/// Catch-all secret key-value assignment rules (run after specific signatures and user custom rules).
static GENERIC_SECRET_RULES: LazyLock<Vec<BuiltinRule>> = LazyLock::new(|| {
    vec![
        // Double-quoted password/secret/token assignments & CLI flags (strictly `"..."` so embedded `'` never truncates)
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)(?:["']?\b[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|PRIVATE[_-]?KEY|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|BEARER[_-]?TOKEN)\b["']?\s*(?:=|:)\s*|--(?:password|passwd|passphrase|secret|api-key|token|auth-token)(?:=|\s+))"([^"\r\n]{6,128})""#,
            )
            .expect("valid double-quoted password regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        // Single-quoted password/secret/token assignments & CLI flags (strictly `'...'` so embedded `"` never truncates)
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)(?:["']?\b[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|PRIVATE[_-]?KEY|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|BEARER[_-]?TOKEN)\b["']?\s*(?:=|:)\s*|--(?:password|passwd|passphrase|secret|api-key|token|auth-token)(?:=|\s+))'([^'\r\n]{6,128})'"#,
            )
            .expect("valid single-quoted password regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        // Outer-quoted argv secret flags/assignments (`"--password=my super secret"` / `'API_KEY=my super secret'`)
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)"(?:--(?:password|passwd|passphrase|secret|api-key|token|auth-token)|[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN))=([^"\r\n]{6,128})""#,
            )
            .expect("valid outer-double-quoted secret regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r"(?i)'(?:--(?:password|passwd|passphrase|secret|api-key|token|auth-token)|[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN))=([^'\r\n]{6,128})'",
            )
            .expect("valid outer-single-quoted secret regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        // Unterminated quoted secrets (e.g. closing quote swallowed by an unterminated C1/OSC sequence or line truncation)
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)(?:["']?\b[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|PRIVATE[_-]?KEY|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|BEARER[_-]?TOKEN)\b["']?\s*(?:=|:)\s*|--(?:password|passwd|passphrase|secret|api-key|token|auth-token)(?:=|\s+))"([^"\r\n]{6,128})(?:\r|\n|$)"#,
            )
            .expect("valid unterminated double-quoted secret regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)(?:["']?\b[A-Z0-9_-]*?(?:PASSWORD|PASSWD|PASSPHRASE|DB[_-]?PASS(?:WORD)?|CLIENT[_-]?SECRET|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|PRIVATE[_-]?KEY|API[_-]?KEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|BEARER[_-]?TOKEN)\b["']?\s*(?:=|:)\s*|--(?:password|passwd|passphrase|secret|api-key|token|auth-token)(?:=|\s+))'([^'\r\n]{6,128})(?:\r|\n|$)"#,
            )
            .expect("valid unterminated single-quoted secret regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
        BuiltinRule {
            name: "GENERIC_SECRET",
            regex: Regex::new(
                r#"(?i)(?:["']?(?:[A-Z0-9_-]*?(?:API[_-]?KEY|SECRET(?:[_-]?KEY)?|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|PASSWORD|PASSWD|PASSPHRASE|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|BEARER[_-]?TOKEN|DB[_-]?PASS(?:WORD)?|TOKEN))["']?\s*(?:=|:)\s*['"]?|--(?:token|api-key|secret|password|passwd|passphrase|auth-token)(?:=|\s+)['"]?)([^\s'",;}\]]{8,})"#,
            )
            .expect("valid generic secret regex"),
            secret_group: Some(1),
            skip_placeholders: true,
        },
    ]
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .expect("valid uuid regex")
});

static ISO_TS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}").expect("valid iso ts regex")
});

static GIT_CONTEXT_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^\s*(?:commit|tree|parent|merge|index|author)\s+[0-9a-f]{7,}|sha(?:1|256|384|512)[:\-]|integrity[:\s]|digest[:\s]|etag[:\s]|md5[:\-])",
    )
    .expect("valid git context regex")
});

static ALREADY_REDACTED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[REDACTED(?::[A-Z0-9_]+(?:#\d+)?)?\]").expect("valid redacted marker regex")
});

/// Represents a byte span in the input scheduled for replacement.
#[derive(Debug, Clone)]
struct SpanReplacement {
    start: usize,
    end: usize,
    rule: String,
    raw_secret: String,
}

const USER_REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;

impl Redactor {
    /// Compiles a new [`Redactor`] from [`ScrubConfig`].
    pub fn from_config(config: &ScrubConfig) -> Result<Self, ScrubError> {
        config.validate()?;

        if config.redact_secrets {
            let _ = LazyLock::force(&BUILTIN_RULES);
            let _ = LazyLock::force(&COOKIE_HEADER_RE);
            let _ = LazyLock::force(&GENERIC_SECRET_RULES);
        }

        let mut custom_rules = Vec::with_capacity(config.custom_rules.len());
        for rule in &config.custom_rules {
            let regex = RegexBuilder::new(&rule.pattern)
                .size_limit(USER_REGEX_SIZE_LIMIT)
                .dfa_size_limit(USER_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|source| ScrubError::InvalidRegex {
                    name: rule.name.clone(),
                    source,
                })?;
            custom_rules.push(CompiledCustomRule {
                name: normalize_rule_name(&rule.name),
                regex,
            });
        }

        let mut allowlist = Vec::with_capacity(config.allowlist.len());
        for (idx, pattern) in config.allowlist.iter().enumerate() {
            let regex = RegexBuilder::new(pattern)
                .size_limit(USER_REGEX_SIZE_LIMIT)
                .dfa_size_limit(USER_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|source| ScrubError::InvalidRegex {
                    name: format!("allowlist[{idx}]"),
                    source,
                })?;
            allowlist.push(regex);
        }

        let hex_entropy_threshold = (config.entropy_threshold - 1.1).clamp(2.8, 3.9);

        Ok(Self {
            redact_secrets: config.redact_secrets,
            redact_entropy: config.redact_entropy,
            entropy_threshold: config.entropy_threshold,
            hex_entropy_threshold,
            min_entropy_length: config.min_entropy_length,
            style: config.redact_style,
            custom_rules,
            allowlist,
        })
    }

    /// Scans and redacts all detected secrets in `input`.
    pub fn redact(&self, input: &str) -> RedactOutput {
        if !self.redact_secrets || input.is_empty() {
            return RedactOutput {
                text: input.to_string(),
                total_redactions: 0,
                redactions_by_rule: BTreeMap::new(),
                findings: Vec::new(),
            };
        }

        // Fast check for ANSI/C1 escapes, BiDi overrides, zero-width format characters, or stray
        // C0/NUL bytes that could split tokens or smuggle secrets past regex boundaries.
        let has_escape_or_smuggling = needs_smuggling_or_ansi_view(input);
        let stripped_with_map = if has_escape_or_smuggling {
            Some(crate::ansi::strip_ansi_with_byte_map(input))
        } else {
            None
        };
        let scan_input: &str = stripped_with_map
            .as_ref()
            .map_or(input, |(stripped, _)| stripped.as_str());

        let mut spans = self.collect_spans_in_view(scan_input);

        if let Some((_, ref byte_map)) = stripped_with_map {
            let mut input_occupied = OccupiedSpans::default();
            for span in &mut spans {
                map_span_to_input(input, byte_map, span);
                input_occupied.insert(span.start, span.end);
            }

            // When 7-bit or 8-bit string-control sequences (`OSC`, `DCS`, `SOS`, `PM`, `APC`)
            // are present (e.g., `--no-ansi`, `--preset redact-only`, or `analyze_secrets`),
            // also scan an OSC-preserving view so secrets inside OSC-8 URLs or titles never escape.
            if has_string_control_escape(input) {
                let (osc_view, osc_map) =
                    crate::ansi::strip_invisible_preserving_osc_with_byte_map(input);
                for mut extra in self.collect_spans_in_view(&osc_view) {
                    map_span_to_input(input, &osc_map, &mut extra);
                    if extra.start < extra.end && !input_occupied.overlaps(extra.start, extra.end) {
                        input_occupied.insert(extra.start, extra.end);
                        spans.push(extra);
                    }
                }
            }
        }

        if spans.is_empty() {
            return RedactOutput {
                text: input.to_string(),
                total_redactions: 0,
                redactions_by_rule: BTreeMap::new(),
                findings: Vec::new(),
            };
        }

        // Sort spans by start offset for single-pass deterministic reconstruction.
        spans.sort_by_key(|s| s.start);

        let line_starts = compute_line_starts(input);
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        let mut redactions_by_rule: BTreeMap<String, usize> = BTreeMap::new();
        let mut findings: Vec<SecretFinding> = Vec::with_capacity(spans.len());

        // Per-run correlation indices for `RedactStyle::Indexed`: `(rule, raw_secret) -> 1-based id`.
        let mut indexed_ids: HashMap<(String, String), usize> = HashMap::new();
        let mut next_rule_id: HashMap<String, usize> = HashMap::new();

        for span in spans {
            if span.start < cursor
                || span.end <= span.start
                || span.end > input.len()
                || !input.is_char_boundary(span.start)
                || !input.is_char_boundary(span.end)
            {
                continue;
            }
            out.push_str(&input[cursor..span.start]);

            let placeholder = match self.style {
                RedactStyle::Labeled => format!("[REDACTED:{}]", span.rule),
                RedactStyle::Minimal => "[REDACTED]".to_string(),
                RedactStyle::Indexed => {
                    let key = (span.rule.clone(), span.raw_secret.clone());
                    let id = *indexed_ids.entry(key).or_insert_with(|| {
                        let counter = next_rule_id.entry(span.rule.clone()).or_insert(0);
                        *counter += 1;
                        *counter
                    });
                    format!("[REDACTED:{}#{id}]", span.rule)
                }
            };

            out.push_str(&placeholder);
            *redactions_by_rule.entry(span.rule.clone()).or_insert(0) += 1;
            let line = byte_offset_to_line(&line_starts, span.start);
            findings.push(SecretFinding {
                rule: span.rule,
                line,
                placeholder,
            });
            cursor = span.end;
        }
        out.push_str(&input[cursor..]);

        let total_redactions = findings.len();
        RedactOutput {
            text: out,
            total_redactions,
            redactions_by_rule,
            findings,
        }
    }

    fn collect_spans_in_view(&self, scan_input: &str) -> Vec<SpanReplacement> {
        let mut spans: Vec<SpanReplacement> = Vec::new();
        if scan_input.is_empty() {
            return spans;
        }

        // Pre-record existing `[REDACTED...]` markers as protected spans so re-scrubbing is idempotent.
        let mut occupied = OccupiedSpans::default();
        if scan_input.contains("[REDACTED") {
            for m in ALREADY_REDACTED_RE.find_iter(scan_input) {
                occupied.insert(m.start(), m.end());
            }
        }

        // 1. Built-in regex rules (highest specificity first) + structured Cookie/Set-Cookie headers.
        for rule in BUILTIN_RULES.iter() {
            for caps in rule.regex.captures_iter(scan_input) {
                let target = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => caps.get(0),
                };
                let Some(m) = target else {
                    continue;
                };
                let secret = m.as_str();
                if secret.is_empty()
                    || occupied.overlaps(m.start(), m.end())
                    || self.is_allowlisted(secret)
                    || (rule.skip_placeholders
                        && is_span_placeholder(scan_input, m.start(), m.end()))
                {
                    continue;
                }
                occupied.insert(m.start(), m.end());
                spans.push(SpanReplacement {
                    start: m.start(),
                    end: m.end(),
                    rule: rule.name.to_string(),
                    raw_secret: secret.to_string(),
                });
            }
        }
        self.collect_cookie_spans(scan_input, &mut occupied, &mut spans);

        // 2. User-provided custom regex rules (higher specificity than generic assignment fallback).
        for rule in &self.custom_rules {
            for caps in rule.regex.captures_iter(scan_input) {
                let target = caps.get(1).or_else(|| caps.get(0));
                let Some(m) = target else {
                    continue;
                };
                let secret = m.as_str();
                if secret.is_empty()
                    || occupied.overlaps(m.start(), m.end())
                    || self.is_allowlisted(secret)
                {
                    continue;
                }
                occupied.insert(m.start(), m.end());
                spans.push(SpanReplacement {
                    start: m.start(),
                    end: m.end(),
                    rule: rule.name.clone(),
                    raw_secret: secret.to_string(),
                });
            }
        }

        // 3. Generic secret assignment fallback (ENV, JSON, YAML, CLI flags).
        for rule in GENERIC_SECRET_RULES.iter() {
            for caps in rule.regex.captures_iter(scan_input) {
                let target = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => caps.get(0),
                };
                let Some(m) = target else {
                    continue;
                };
                let secret = m.as_str();
                if secret.is_empty()
                    || occupied.overlaps(m.start(), m.end())
                    || self.is_allowlisted(secret)
                    || (rule.skip_placeholders
                        && is_span_placeholder(scan_input, m.start(), m.end()))
                {
                    continue;
                }
                occupied.insert(m.start(), m.end());
                spans.push(SpanReplacement {
                    start: m.start(),
                    end: m.end(),
                    rule: rule.name.to_string(),
                    raw_secret: secret.to_string(),
                });
            }
        }

        // 4. Shannon entropy scan over remaining unredacted tokens.
        if self.redact_entropy {
            self.collect_entropy_spans(scan_input, &mut occupied, &mut spans);
        }

        spans
    }

    fn is_allowlisted(&self, candidate: &str) -> bool {
        self.allowlist.iter().any(|re| re.is_match(candidate))
    }

    fn collect_cookie_spans(
        &self,
        scan_input: &str,
        occupied: &mut OccupiedSpans,
        spans: &mut Vec<SpanReplacement>,
    ) {
        for caps in COOKIE_HEADER_RE.captures_iter(scan_input) {
            let (Some(header_kind), Some(body_match)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            let is_set_cookie = header_kind.as_str().eq_ignore_ascii_case("set-cookie");
            let body = body_match.as_str();
            let body_base = body_match.start();

            let mut rel_offset = 0usize;
            for (pair_idx, raw_seg) in body.split(';').enumerate() {
                let seg_start = body_base + rel_offset;
                rel_offset += raw_seg.len() + 1;

                // In `Set-Cookie:`, only the first `;`-delimited segment is `name=value`;
                // subsequent segments (`Path=/`, `Domain=...`, `Expires=...`, `HttpOnly`) are attributes.
                if is_set_cookie && pair_idx > 0 {
                    break;
                }

                let trimmed_lead = raw_seg.trim_start();
                let lead_ws = raw_seg.len() - trimmed_lead.len();
                let Some(eq_idx) = trimmed_lead.find('=') else {
                    continue;
                };

                let cookie_name = trimmed_lead[..eq_idx].trim();
                if cookie_name.is_empty() || is_non_sensitive_cookie_name(cookie_name) {
                    continue;
                }

                let after_eq = &trimmed_lead[eq_idx + 1..];
                let val_trimmed_lead = after_eq.trim_start();
                let val_lead_ws = after_eq.len() - val_trimmed_lead.len();
                let val_clean = val_trimmed_lead.trim_end_matches(|c: char| {
                    c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | '&' | '#')
                });

                if val_clean.len() < 8 {
                    continue;
                }

                let val_start = seg_start + lead_ws + eq_idx + 1 + val_lead_ws;
                let val_end = val_start + val_clean.len();

                if occupied.overlaps(val_start, val_end)
                    || self.is_allowlisted(val_clean)
                    || is_span_placeholder(scan_input, val_start, val_end)
                {
                    continue;
                }

                let should_redact = is_sensitive_cookie_name(cookie_name)
                    || (is_set_cookie && val_clean.len() >= 12)
                    || (val_clean.len() >= 16 && shannon_entropy(val_clean) >= 3.8);

                if should_redact {
                    occupied.insert(val_start, val_end);
                    spans.push(SpanReplacement {
                        start: val_start,
                        end: val_end,
                        rule: "COOKIE_SECRET".to_string(),
                        raw_secret: val_clean.to_string(),
                    });
                }
            }
        }
    }

    fn collect_entropy_spans(
        &self,
        input: &str,
        occupied: &mut OccupiedSpans,
        spans: &mut Vec<SpanReplacement>,
    ) {
        let mut line_offset = 0usize;
        for raw_line in input.split_inclusive('\n') {
            let line_is_git_or_digest = GIT_CONTEXT_LINE_RE.is_match(raw_line);
            let bytes = raw_line.as_bytes();
            let mut i = 0usize;

            while i < bytes.len() {
                // Advance to start of candidate token
                while i < bytes.len() && is_token_delimiter(bytes[i]) {
                    i += 1;
                }
                let tok_start = i;
                while i < bytes.len() && !is_token_delimiter(bytes[i]) {
                    i += 1;
                }
                let tok_end = i;
                if tok_end <= tok_start {
                    continue;
                }

                let raw_tok = &raw_line[tok_start..tok_end];
                // If token looks like `flag=VALUE` or `key:VALUE`, inspect the RHS value as well.
                let (rel_start, candidate) = extract_rhs_candidate(raw_tok);
                let abs_start = line_offset + tok_start + rel_start;
                let abs_end = abs_start + candidate.len();

                let is_braced_env_ref = abs_start >= 2
                    && &input.as_bytes()[abs_start - 2..abs_start] == b"${"
                    && input.as_bytes().get(abs_end) == Some(&b'}')
                    && is_env_var_placeholder(&input[abs_start - 2..=abs_end]);

                if candidate.len() < self.min_entropy_length
                    || is_braced_env_ref
                    || occupied.overlaps(abs_start, abs_end)
                    || self.is_allowlisted(candidate)
                    || is_non_secret_token(candidate, line_is_git_or_digest)
                {
                    continue;
                }

                if let Some(rule_name) =
                    self.classify_high_entropy(candidate, line_is_git_or_digest)
                {
                    occupied.insert(abs_start, abs_end);
                    spans.push(SpanReplacement {
                        start: abs_start,
                        end: abs_end,
                        rule: rule_name.to_string(),
                        raw_secret: candidate.to_string(),
                    });
                }
            }

            line_offset += raw_line.len();
        }
    }

    fn classify_high_entropy(
        &self,
        token: &str,
        line_is_git_or_digest: bool,
    ) -> Option<&'static str> {
        let entropy = shannon_entropy(token);

        // Pure hexadecimal string (e.g., 32..=128 char hex API keys / HMAC secrets)
        if token.bytes().all(|b| b.is_ascii_hexdigit()) {
            if line_is_git_or_digest {
                return None;
            }
            // Skip standard single-case 40-char git SHA-1 and 64-char SHA-256 digests,
            // while still flagging mixed-case hex tokens of unusual casing.
            if (token.len() == 40 || token.len() == 64) && !is_mixed_hex_case(token) {
                return None;
            }
            if token.len() >= 32 && entropy >= self.hex_entropy_threshold {
                return Some("HIGH_ENTROPY_HEX");
            }
            return None;
        }

        // Must be printable ASCII secret-alphabet characters
        if !token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'.')
        }) {
            return None;
        }

        let classes = char_class_count(token);
        let has_digit = token.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = token.bytes().any(|b| b.is_ascii_alphabetic());

        // Require both letters and digits plus at least 3 character classes (or >=32 chars with 2+ classes)
        // to eliminate false positives on CamelCase identifiers, snake_case names, and prose.
        let meets_diversity = (classes >= 3 && has_digit && has_alpha)
            || (token.len() >= 32 && classes >= 2 && has_digit && has_alpha);

        if meets_diversity && entropy >= self.entropy_threshold {
            Some("HIGH_ENTROPY_SECRET")
        } else {
            None
        }
    }
}

fn is_mixed_hex_case(token: &str) -> bool {
    token.bytes().any(|b| b.is_ascii_lowercase()) && token.bytes().any(|b| b.is_ascii_uppercase())
}

/// Calculates the exact Shannon entropy (in bits per character) of `s`.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        freq[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn char_class_count(s: &str) -> usize {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for b in s.bytes() {
        if b.is_ascii_lowercase() {
            lower = true;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_digit() {
            digit = true;
        } else {
            symbol = true;
        }
    }
    usize::from(lower) + usize::from(upper) + usize::from(digit) + usize::from(symbol)
}

fn is_token_delimiter(b: u8) -> bool {
    b == 0x1B
        || b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b','
                | b';'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b'`'
        )
}

fn extract_rhs_candidate(token: &str) -> (usize, &str) {
    // Strip trailing punctuation like `.` or `:` that may end a log sentence
    let trimmed = token.trim_end_matches(['.', ':', '!']);
    // Look for `key=value` where `=` is not trailing Base64 padding
    if let Some(eq_idx) = trimmed.find('=') {
        let lhs = &trimmed[..eq_idx];
        let rhs = &trimmed[eq_idx + 1..];
        if !lhs.is_empty()
            && !rhs.is_empty()
            && rhs.bytes().any(|b| b != b'=')
            && !lhs.contains('/')
        {
            return (eq_idx + 1, rhs);
        }
    }
    // Look for `key:VALUE` (YAML/log pairs) while avoiding URL schemes, Rust `::` paths,
    // timestamps, and `host:port` / `file:line` pairs.
    if !trimmed.contains("://") && !trimmed.contains("::") && !ISO_TS_RE.is_match(trimmed) {
        if let Some(colon_idx) = trimmed.find(':') {
            let lhs = &trimmed[..colon_idx];
            let rhs = &trimmed[colon_idx + 1..];
            let lhs_is_key = !lhs.is_empty()
                && !lhs.bytes().all(|b| b.is_ascii_digit())
                && lhs
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
            if lhs_is_key && !rhs.is_empty() && !rhs.bytes().all(|b| b.is_ascii_digit()) {
                return (colon_idx + 1, rhs);
            }
        }
    }
    (0, trimmed)
}

fn looks_like_relative_file_path(token: &str) -> bool {
    // Base64-like blobs with `+` or trailing `=` are secrets, not filesystem paths.
    if token.contains('+') || token.ends_with('=') {
        return false;
    }
    // High-entropy tokens (or 40-char AWS-style Base64 blobs) with mixed upper/lower/digits and
    // no common lowercase file extension are raw Base64 secrets containing `/` characters.
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let is_base64_40 = token.len() == 40
        && has_upper
        && has_lower
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'='));
    if is_base64_40
        || (token.len() >= 24
            && has_upper
            && has_lower
            && has_digit
            && shannon_entropy(token) >= 4.0)
    {
        let last_seg = token.rsplit('/').next().unwrap_or("");
        let has_extension = last_seg.rsplit_once('.').is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && (1..=6).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_lowercase())
        });
        if !has_extension {
            return false;
        }
    }
    true
}

fn is_non_secret_token(token: &str, line_is_git_or_digest: bool) -> bool {
    if is_obvious_placeholder(token) {
        return true;
    }
    // URLs (handled by URL_CREDENTIALS & QUERY_SECRET regexes)
    if token.starts_with("http://")
        || token.starts_with("https://")
        || token.starts_with("ssh://")
        || token.starts_with("git://")
        || token.starts_with("file://")
    {
        return true;
    }
    // File paths (Unix or Windows)
    if token.starts_with('/')
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with("~/")
        || token.contains('\\')
        || (token.matches('/').count() >= 2 && looks_like_relative_file_path(token))
    {
        return true;
    }
    // Rust / C++ qualified paths or crate::module symbols
    if token.contains("::") {
        return true;
    }
    // Standard UUIDs and ISO timestamps
    if UUID_RE.is_match(token) || ISO_TS_RE.is_match(token) {
        return true;
    }
    // Dotted domain / package / semantic versions with >= 3 dots (e.g. org.apache.commons.foo)
    if token.matches('.').count() >= 3 {
        return true;
    }
    // Cargo/Rust build artifact hashes like `agentscrub-9a4b8c1d2e3f4a5b`
    if let Some((prefix, suffix)) = token.rsplit_once('-') {
        if !prefix.is_empty() && suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    // SRI / digest prefixes (`sha256-....`, `sha512-...`)
    line_is_git_or_digest
        && (token.starts_with("sha256-")
            || token.starts_with("sha384-")
            || token.starts_with("sha512-")
            || token.starts_with("sha256:"))
}

fn is_span_placeholder(scan_input: &str, start: usize, end: usize) -> bool {
    let slice = &scan_input[start..end];
    if slice.starts_with("${") && scan_input.as_bytes().get(end) == Some(&b'}') {
        return is_obvious_placeholder(&scan_input[start..=end]);
    }
    is_obvious_placeholder(slice)
}

fn is_non_sensitive_cookie_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "theme"
            | "color_theme"
            | "color-theme"
            | "dark_mode"
            | "dark-mode"
            | "lang"
            | "language"
            | "locale"
            | "tz"
            | "timezone"
            | "currency"
            | "consent"
            | "cookie_consent"
            | "gdpr"
            | "ui_mode"
            | "layout"
            | "sidebar"
            | "view"
            | "sort"
            | "filter"
            | "page"
            | "per_page"
    )
}

fn is_sensitive_cookie_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("__host-")
        || lower.starts_with("__secure-")
        || matches!(
            lower.as_str(),
            "connect.sid" | "phpsessid" | "jsessionid" | "asp.net_sessionid"
        )
        || [
            "sess", "sid", "auth", "token", "jwt", "csrf", "xsrf", "secret", "key", "cred",
            "login", "sso", "oauth", "remember", "ticket",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
}

fn is_env_var_placeholder(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix("${").and_then(|rest| rest.strip_suffix('}')) {
        let mut bytes = inner.bytes();
        return bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'));
    }
    if let Some(rest) = s.strip_prefix("$env:").or_else(|| s.strip_prefix("$ENV:")) {
        let mut bytes = rest.bytes();
        return bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if let Some(rest) = s.strip_prefix('$') {
        // Unbraced shell environment variable placeholders use uppercase `$_` / `$VAR_NAME`
        // (whereas passwords like `$uperS3cret` or bcrypt `$2b$12$...` contain lowercase/digits/$).
        let mut bytes = rest.bytes();
        return rest.len() >= 2
            && bytes
                .next()
                .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
            && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    false
}

fn is_obvious_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if is_env_var_placeholder(trimmed)
        || trimmed.starts_with('<')
        || trimmed.starts_with("{{")
        || trimmed.starts_with("[REDACTED")
        || trimmed
            .bytes()
            .all(|b| b == b'*' || b == b'x' || b == b'X' || b == b'.')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "undefined"
            | "deleted"
            | "changeme"
            | "replace_me"
            | "replace-me"
            | "your_api_key"
            | "your-api-key"
            | "your_secret_here"
            | "your_token_here"
            | "example"
            | "example_key"
            | "placeholder"
            | "redacted"
            | "dummy"
            | "test_token"
            | "localhost"
    ) {
        return true;
    }
    let has_template_prefix = lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("example_")
        || lower.starts_with("example-")
        || lower.starts_with("dummy_")
        || lower.starts_with("dummy-");
    has_template_prefix
        && trimmed.len() <= 32
        && !trimmed.bytes().any(|b| b.is_ascii_digit())
        && shannon_entropy(trimmed) < 3.8
}

/// Non-overlapping half-open byte intervals `[start, end)` supporting `O(log K)` overlap checks.
#[derive(Default)]
struct OccupiedSpans(BTreeMap<usize, usize>);

impl OccupiedSpans {
    fn overlaps(&self, start: usize, end: usize) -> bool {
        if start >= end || self.0.is_empty() {
            return false;
        }
        if let Some((&_prev_start, &prev_end)) = self.0.range(..=start).next_back() {
            if prev_end > start {
                return true;
            }
        }
        if let Some((&next_start, &_next_end)) = self.0.range(start..).next() {
            if next_start < end {
                return true;
            }
        }
        false
    }

    fn insert(&mut self, start: usize, end: usize) {
        if start < end {
            self.0.insert(start, end);
        }
    }
}

fn normalize_rule_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "CUSTOM".to_string()
    } else {
        cleaned
    }
}

fn compute_line_starts(s: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in s.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx,
    }
}

/// Fast byte-level precheck determining whether `input` may contain ANSI/C1 escapes, `BiDi`
/// overrides, zero-width smuggling characters, or stray C0/NUL controls.
fn needs_smuggling_or_ansi_view(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1B || b == 0x7F || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
            return true;
        }
        if b >= 0xC2 {
            // Check lead bytes of C1 (0xC2 0x80..=0x9F), U+00AD (0xC2 0xAD), U+034F (0xCD 0x8F),
            // U+061C (0xD8 0x9C), U+180E (0xE1), U+200B..=U+2069 (0xE2), U+FE00..=U+FEFF (0xEF).
            if matches!(b, 0xC2 | 0xCD | 0xD8 | 0xE1 | 0xE2 | 0xEF) {
                if let Some(ch) = input[i..].chars().next() {
                    if crate::ansi::is_invisible_smuggling_char(ch) || ch.is_control() {
                        return true;
                    }
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` only when `input` contains 7-bit (`ESC ]/P/X/^/_`) or 8-bit C1
/// (`0x90/0x98/0x9D/0x9E/0x9F`) string-control introducers that could carry OSC/DCS payloads.
fn has_string_control_escape(input: &str) -> bool {
    let bytes = input.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == 0x1B
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b']' | b'P' | b'X' | b'^' | b'_')
        {
            return true;
        }
        if b == 0xC2
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], 0x90 | 0x98 | 0x9D | 0x9E | 0x9F)
        {
            return true;
        }
    }
    false
}

/// Maps a `[start, end)` span matched in a byte-mapped stripped view back onto valid UTF-8
/// boundaries in `input`, snapping multi-byte lead offsets cleanly and absorbing any trailing
/// `BiDi` or zero-width format characters clinging directly to the end of the secret.
fn map_span_to_input(input: &str, byte_map: &[usize], span: &mut SpanReplacement) {
    if span.start >= span.end || span.end > byte_map.len() {
        span.start = 0;
        span.end = 0;
        return;
    }
    let mut orig_start = byte_map[span.start].min(input.len());
    while orig_start > 0 && !input.is_char_boundary(orig_start) {
        orig_start -= 1;
    }

    let mut orig_end = byte_map[span.end - 1].saturating_add(1).min(input.len());
    while orig_end < input.len() && !input.is_char_boundary(orig_end) {
        orig_end += 1;
    }

    // Absorb trailing BiDi overrides or zero-width format chars immediately clinging to the secret
    // (e.g., `AKIA\u{202E}IOSFODNN7EXAMPLE\u{202C}`), without touching ZWJ (`\u{200D}`) or ANSI.
    while orig_end < input.len() {
        let Some(ch) = input[orig_end..].chars().next() else {
            break;
        };
        if crate::ansi::is_bidi_control(ch)
            || matches!(ch, '\u{00AD}' | '\u{200B}' | '\u{2060}' | '\u{FEFF}')
        {
            orig_end += ch.len_utf8();
        } else {
            break;
        }
    }

    span.start = orig_start;
    span.end = orig_end;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CustomRule;

    #[test]
    fn redacts_major_provider_keys_and_preserves_context() {
        let stripe_fake = ["sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("");
        let log = format!(
            "\
OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz
ANTHROPIC_API_KEY=sk-ant-api03-1234567890abcdefghijklmnopqrstuvwxyzABCD
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz
GOOGLE_KEY=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeZx
STRIPE={stripe_fake}
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
DATABASE_URL=postgres://admin:S3cur3P@ssw0rd!@db.internal:5432/prod
"
        );
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(&log);

        assert!(res.text.contains("OPENAI_API_KEY=[REDACTED:OPENAI_KEY]"));
        assert!(res
            .text
            .contains("ANTHROPIC_API_KEY=[REDACTED:ANTHROPIC_KEY]"));
        assert!(res
            .text
            .contains("AWS_ACCESS_KEY_ID=[REDACTED:AWS_ACCESS_KEY]"));
        assert!(res.text.contains("GITHUB_TOKEN=[REDACTED:GITHUB_TOKEN]"));
        assert!(res.text.contains("GOOGLE_KEY=[REDACTED:GOOGLE_API_KEY]"));
        assert!(res.text.contains("STRIPE=[REDACTED:STRIPE_KEY]"));
        assert!(res
            .text
            .contains("Authorization: Bearer [REDACTED:JWT_TOKEN]"));
        assert!(res.text.contains(
            "DATABASE_URL=postgres://admin:[REDACTED:URL_CREDENTIALS]@db.internal:5432/prod"
        ));
        assert!(!res.text.contains("S3cur3P"));
        assert!(!res.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(res.total_redactions >= 8);
    }

    #[test]
    fn redacts_multiline_pem_private_key() {
        let log = "\
Loading certificate...
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA7p0examplekeymaterial1234567890
ABCDEF1234567890abcdef1234567890
-----END RSA PRIVATE KEY-----
Done loading.
";
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(log);

        assert!(res.text.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!res.text.contains("MIIEowIBAAKCAQEA"));
        assert!(res.text.contains("Done loading."));
    }

    #[test]
    fn detects_high_entropy_secret_without_false_positives() {
        let log = "\
commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4
uuid=550e8400-e29b-41d4-a716-446655440000
path=/usr/local/lib/node_modules/typescript/lib/typescript.js
symbol=std::collections::HashMap::with_capacity_and_hasher
mystery_blob=9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU
";
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(log);

        assert!(res
            .text
            .contains("commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4"));
        assert!(res
            .text
            .contains("uuid=550e8400-e29b-41d4-a716-446655440000"));
        assert!(res
            .text
            .contains("path=/usr/local/lib/node_modules/typescript/lib/typescript.js"));
        assert!(res
            .text
            .contains("symbol=std::collections::HashMap::with_capacity_and_hasher"));
        assert!(res
            .text
            .contains("mystery_blob=[REDACTED:HIGH_ENTROPY_SECRET]"));
    }

    #[test]
    fn indexed_style_correlates_matching_secrets_without_leaking() {
        let log =
            "first=AKIAIOSFODNN7EXAMPLE\nsecond=AKIAIOSFODNN7OTHER99\nthird=AKIAIOSFODNN7EXAMPLE\n";
        let cfg = ScrubConfig {
            redact_style: RedactStyle::Indexed,
            ..ScrubConfig::default()
        };
        let redactor = Redactor::from_config(&cfg).expect("redactor");
        let res = redactor.redact(log);
        assert_eq!(
            res.text,
            "first=[REDACTED:AWS_ACCESS_KEY#1]\nsecond=[REDACTED:AWS_ACCESS_KEY#2]\nthird=[REDACTED:AWS_ACCESS_KEY#1]\n"
        );
    }

    #[test]
    fn custom_rules_and_allowlist_work() {
        let log = "internal=CORP-998877665544\nsafe=AKIAIOSFODNN7EXAMPLE\n";
        let cfg = ScrubConfig {
            custom_rules: vec![CustomRule {
                name: "corp-token".to_string(),
                pattern: r"CORP-\d{12}".to_string(),
            }],
            allowlist: vec!["AKIAIOSFODNN7EXAMPLE".to_string()],
            ..ScrubConfig::default()
        };
        let redactor = Redactor::from_config(&cfg).expect("redactor");
        let res = redactor.redact(log);
        assert!(res.text.contains("internal=[REDACTED:CORP_TOKEN]"));
        assert!(res.text.contains("safe=AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn skips_obvious_placeholders_and_is_idempotent() {
        let log = "API_KEY=your_api_key_here\nPASSWORD=$DB_PASSWORD\nSECRET=changeme\n";
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(log);
        assert_eq!(res.text, log);
        assert_eq!(res.total_redactions, 0);

        let already = "TOKEN=[REDACTED:GITHUB_TOKEN]\n";
        let res2 = redactor.redact(already);
        assert_eq!(res2.text, already);
        assert_eq!(res2.total_redactions, 0);
    }

    #[test]
    fn shannon_entropy_sanity() {
        assert!((shannon_entropy("aaaaaaaaaa") - 0.0).abs() < 1e-9);
        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-9);
        assert!(shannon_entropy("9xK2mP7vQ4wL8nR1zB5cT3yF") > 4.5);
    }

    #[test]
    fn redacts_saas_registry_query_json_cli_and_hex_secrets() {
        let slack_fake = [
            "xoxb-",
            "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx",
        ]
        .join("");
        let sendgrid_fake = [
            "SG.",
            "abcdefghijklmnopqrstuv.",
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
        ]
        .join("");
        let log = format!(
            r#"
npm=npm_1234567890abcdefghijklmnopqrstuvwxyz
hf=hf_1234567890abcdefghijklmnopqrstuvwxyz
gitlab=glpat-1234567890abcdefghij
slack={slack_fake}
sendgrid={sendgrid_fake}
url=https://api.example.com/v1/data?api_key=supersecretqueryval123&mode=fast
json={{"client_secret": "my_very_secret_oauth_val"}}
cli=curl --token super_secret_cli_token https://example.com
hex_blob=a1b2c3d4e5f60718293a4b5c6d7e8f901a2b
"#
        );
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(&log);

        assert!(res.text.contains("npm=[REDACTED:NPM_TOKEN]"));
        assert!(res.text.contains("hf=[REDACTED:HUGGINGFACE_TOKEN]"));
        assert!(res.text.contains("gitlab=[REDACTED:GITLAB_TOKEN]"));
        assert!(res.text.contains("slack=[REDACTED:SLACK_TOKEN]"));
        assert!(res.text.contains("sendgrid=[REDACTED:SENDGRID_KEY]"));
        assert!(res
            .text
            .contains("?api_key=[REDACTED:QUERY_SECRET]&mode=fast"));
        assert!(res
            .text
            .contains(r#"{"client_secret": "[REDACTED:GENERIC_SECRET]"}"#));
        assert!(res
            .text
            .contains("curl --token [REDACTED:GENERIC_SECRET] https://example.com"));
        assert!(res.text.contains("hex_blob=[REDACTED:HIGH_ENTROPY_HEX]"));
        assert_eq!(res.total_redactions, 9);
    }

    #[test]
    fn minimal_style_emits_compact_redacted_marker() {
        let cfg = ScrubConfig {
            redact_style: RedactStyle::Minimal,
            ..ScrubConfig::default()
        };
        let redactor = Redactor::from_config(&cfg).expect("redactor");
        let res = redactor.redact("key=AKIAIOSFODNN7EXAMPLE\n");
        assert_eq!(res.text, "key=[REDACTED]\n");
    }

    #[test]
    fn redacts_ansi_wrapped_secrets_while_preserving_ansi_codes() {
        let log = "\x1b[31mghp_1234567890abcdefghijklmnopqrstuvwxyz\x1b[0m\n\
                   OPENAI_API_KEY=\x1b[32msk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\x1b[0m\n\
                   \x1b[33m9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU\x1b[0m\n";
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(log);

        assert!(res.text.contains("\x1b[31m[REDACTED:GITHUB_TOKEN]\x1b[0m"));
        assert!(res
            .text
            .contains("OPENAI_API_KEY=\x1b[32m[REDACTED:OPENAI_KEY]\x1b[0m"));
        assert!(res
            .text
            .contains("\x1b[33m[REDACTED:HIGH_ENTROPY_SECRET]\x1b[0m"));
        assert!(!res.text.contains("ghp_123456"));
        assert!(!res.text.contains("sk-proj-AbCd"));
        assert!(!res.text.contains("9xK2mP7vQ4wL"));
    }

    #[test]
    fn redacts_truncated_pem_keys_and_base64_with_slashes() {
        let head_truncated = "\
Loading key:
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA7p0/example/key/material+1234567890==
ABCDEF1234567890/abcdef/1234567890+xyz==
";
        let tail_truncated = "\
MIIEowIBAAKCAQEA7p0/example/key/material+1234567890==
ABCDEF1234567890/abcdef/1234567890+xyz==
-----END RSA PRIVATE KEY-----
Done.
";
        let base64_blob = "raw_blob=9xK2/mP7v/Q4wL8nR1zB5cT3yF6hJ0+dG8sA4eU=\n\
                           rel_path=src/core/config.rs\n";

        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res_head = redactor.redact(head_truncated);
        assert!(res_head.text.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!res_head.text.contains("MIIEowIBAAKCAQEA"));

        let res_tail = redactor.redact(tail_truncated);
        assert!(res_tail.text.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!res_tail.text.contains("MIIEowIBAAKCAQEA"));
        assert!(res_tail.text.contains("Done."));

        let res_b64 = redactor.redact(base64_blob);
        assert!(res_b64
            .text
            .contains("raw_blob=[REDACTED:HIGH_ENTROPY_SECRET]"));
        assert!(res_b64.text.contains("rel_path=src/core/config.rs"));
    }

    #[test]
    fn redacts_colon_entropy_usernameless_uri_json_auth_and_hyphenated_keys() {
        let log = "\
blob:9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU
cache=redis://:Synthet1cP@ss99@redis.example:6379/0
{\"Authorization\": \"Basic dXNlcjpzeW50aGV0aWM=\"}
X-API-Key: synthetic_header_secret_12345
client-secret: synthetic_yaml_secret_67890
";
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(log);

        assert!(res.text.contains("blob:[REDACTED:HIGH_ENTROPY_SECRET]"));
        assert!(res
            .text
            .contains("cache=redis://:[REDACTED:URL_CREDENTIALS]@redis.example:6379/0"));
        assert!(res
            .text
            .contains("{\"Authorization\": \"Basic [REDACTED:AUTH_HEADER]\"}"));
        assert!(res.text.contains("X-API-Key: [REDACTED:GENERIC_SECRET]"));
        assert!(res
            .text
            .contains("client-secret: [REDACTED:GENERIC_SECRET]"));
        assert!(!res.text.contains("Synthet1cP"));
        assert!(!res.text.contains("dXNlcjpzeW50aGV0aWM="));
        assert!(!res.text.contains("synthetic_header_secret"));
        assert!(!res.text.contains("synthetic_yaml_secret"));
    }

    #[test]
    fn occupied_spans_and_high_density_redaction_regression() {
        use std::fmt::Write as _;

        let mut occupied = OccupiedSpans::default();
        occupied.insert(10, 20);
        occupied.insert(30, 40);
        assert!(occupied.overlaps(10, 20));
        assert!(occupied.overlaps(5, 11));
        assert!(occupied.overlaps(19, 25));
        assert!(occupied.overlaps(12, 18));
        assert!(occupied.overlaps(5, 45));
        assert!(!occupied.overlaps(0, 10));
        assert!(!occupied.overlaps(20, 30));
        assert!(!occupied.overlaps(40, 50));

        // High-density secret log verifies RegexSet prefilter + O(log K) overlap tracking.
        let mut log = String::new();
        for i in 0..500 {
            let _ = writeln!(
                log,
                "line={i} key=ghp_1234567890abcdefghijklmnopqrstuvwxyz token=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz"
            );
        }
        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(&log);
        assert_eq!(res.total_redactions, 1000);
        assert_eq!(res.redactions_by_rule.get("GITHUB_TOKEN"), Some(&500));
        assert_eq!(res.redactions_by_rule.get("ANTHROPIC_KEY"), Some(&500));
        assert!(!res.text.contains("ghp_"));
        assert!(!res.text.contains("sk-ant-"));
    }

    #[test]
    fn redacts_json_aws_secret_and_session_tokens_even_without_entropy() {
        let aws_secret = ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"].join("");
        let aws_session = [
            "FwoGZXIvYXdzEBYaDH0123456789abcdef",
            "ghijklmnopqrstuvwxyzABCDEF0123456789==",
        ]
        .join("");
        let log = format!(
            "{{\"aws_secret_access_key\": \"{aws_secret}\", \"aws_session_token\": \"{aws_session}\"}}\n\
             {{\"SecretAccessKey\": \"{aws_secret}\"}}\n"
        );

        let no_entropy_cfg = ScrubConfig {
            redact_entropy: false,
            ..ScrubConfig::default()
        };
        let redactor = Redactor::from_config(&no_entropy_cfg).expect("redactor");
        let res = redactor.redact(&log);

        assert!(res
            .text
            .contains("\"aws_secret_access_key\": \"[REDACTED:AWS_SECRET_KEY]\""));
        assert!(res
            .text
            .contains("\"aws_session_token\": \"[REDACTED:AWS_SESSION_TOKEN]\""));
        assert!(res
            .text
            .contains("\"SecretAccessKey\": \"[REDACTED:AWS_SECRET_KEY]\""));
        assert!(!res.text.contains("wJalrXUtnFEMI"));
        assert!(!res.text.contains("FwoGZXIvYXdz"));
        assert_eq!(res.total_redactions, 3);
    }

    #[test]
    fn redacts_dollar_passwords_bcrypt_your_prefix_secrets_and_short_jwts() {
        let bcrypt = [
            "$2b$12$",
            "LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4oL2.7.1W.",
        ]
        .join("");
        let short_jwt = [
            "eyJhbGciOiJIUzI1NiJ9.",
            "eyJ1IjoxfQ.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join("");
        let log = format!(
            "DB_PASSWORD=$uperS3cretPass99\n\
             PASSWORD_HASH={bcrypt}\n\
             API_KEY=your_prod_secret_9xK2mP7vQ4wL8nR1zB5cT3yF\n\
             JWT={short_jwt}\n\
             {{\"password\": \"correct horse battery staple\"}}\n\
             ENV_REF=$DB_PASSWORD\n\
             ENV_BRACE=${{DB_PASSWORD}}\n\
             TEMPLATE=your_api_key_here\n"
        );

        let redactor = Redactor::from_config(&ScrubConfig::default()).expect("redactor");
        let res = redactor.redact(&log);

        assert!(res.text.contains("DB_PASSWORD=[REDACTED:GENERIC_SECRET]"));
        assert!(res.text.contains("PASSWORD_HASH=[REDACTED:BCRYPT_HASH]"));
        assert!(res.text.contains("API_KEY=[REDACTED:GENERIC_SECRET]"));
        assert!(res.text.contains("JWT=[REDACTED:JWT_TOKEN]"));
        assert!(res
            .text
            .contains("{\"password\": \"[REDACTED:GENERIC_SECRET]\"}"));
        // True env-var references and low-entropy template placeholders remain unredacted.
        assert!(res.text.contains("ENV_REF=$DB_PASSWORD"));
        assert!(res.text.contains("ENV_BRACE=${DB_PASSWORD}"));
        assert!(res.text.contains("TEMPLATE=your_api_key_here"));
        assert!(!res.text.contains("$uperS3cretPass99"));
        assert!(!res.text.contains("LQv3c1yqBWVHxkd0"));
        assert!(!res.text.contains("your_prod_secret_9xK2"));
        assert!(!res.text.contains("eyJ1IjoxfQ"));
        assert!(!res.text.contains("correct horse battery staple"));
    }

    #[test]
    fn redacts_clipaegis_parity_providers_curl_and_cookies() {
        let supabase = ["sbp_", "0123456789abcdef0123456789abcdef01234567"].join("");
        let telegram = ["123456789:AA", "HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw99"].join("");
        let twilio = ["SK", "0123456789abcdef0123456789abcdef"].join("");
        let cloudflare = [
            "v1.0-",
            "0123456789abcdef01234567-",
            "0123456789abcdef0123456789abcdef01234567",
        ]
        .join("");
        let discord_bot = [
            "MTIzNDU2Nzg5MDEyMzQ1Njc4OQ",
            ".G1a2B3.",
            "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        ]
        .join("");
        let dockerhub = ["dckr_pat_", "AbCdEfGhIjKlMnOpQrStUvWxYz1"].join("");
        let shopify = ["shpat_", "0123456789abcdef0123456789abcdef"].join("");
        let notion = ["ntn_", "0123456789abcdefghijklmnopqrstuvwxyzABCDEF"].join("");
        let linear = ["lin_api_", "0123456789abcdefghijklmnopqrstuvwxyzABCD"].join("");
        let postman = [
            "PMAK-",
            "0123456789abcdef01234567-",
            "0123456789abcdef0123456789abcdef01",
        ]
        .join("");
        let databricks = ["dapi", "0123456789abcdef0123456789abcdef-2"].join("");
        let grafana = ["glsa_", "0123456789abcdefghijklmnopqrstuvwxyz_1a2b3c4d"].join("");
        let vault = ["hvs.", "CAESIJ1234567890abcdefghijklmnop"].join("");
        let putty = [
            "PuTTY-User-Key-File-3: ssh-rsa\n",
            "Encryption: none\n",
            "Private-Lines: 2\n",
            "QUFBQkFRQzdTeW50aGV0aWNQdVRUWUtleURhdGExMjM0NTY=\n",
            "Private-MAC: 0123456789abcdef0123456789abcdef01234567",
        ]
        .join("");

        let log = format!(
            "supa={supabase}\n\
             tg={telegram}\n\
             tw={twilio}\n\
             cf={cloudflare}\n\
             disc={discord_bot}\n\
             dock={dockerhub}\n\
             shop={shopify}\n\
             not={notion}\n\
             lin={linear}\n\
             pm={postman}\n\
             dbx={databricks}\n\
             graf={grafana}\n\
             vlt={vault}\n\
             {putty}\n\
             cmd=curl -sS -u admin:SuperSecretCurlPass99 https://api.example.com\n\
             safe_docker=docker run -u 1000:1000 alpine\n\
             Cookie: theme=dark; session_id=S3cr3tS3ss10nVal99; csrf_token=CsrfSecretVal88\n\
             Set-Cookie: __Host-sid=HostCookieSecret1234; Path=/; HttpOnly; Secure\n"
        );

        let no_entropy_cfg = ScrubConfig {
            redact_entropy: false,
            ..ScrubConfig::default()
        };
        let redactor = Redactor::from_config(&no_entropy_cfg).expect("redactor");
        let res = redactor.redact(&log);

        assert!(res.text.contains("supa=[REDACTED:SUPABASE_TOKEN]"));
        assert!(res.text.contains("tg=[REDACTED:TELEGRAM_BOT_TOKEN]"));
        assert!(res.text.contains("tw=[REDACTED:TWILIO_API_KEY]"));
        assert!(res.text.contains("cf=[REDACTED:CLOUDFLARE_KEY]"));
        assert!(res.text.contains("disc=[REDACTED:DISCORD_BOT_TOKEN]"));
        assert!(res.text.contains("dock=[REDACTED:DOCKERHUB_TOKEN]"));
        assert!(res.text.contains("shop=[REDACTED:SHOPIFY_TOKEN]"));
        assert!(res.text.contains("not=[REDACTED:NOTION_TOKEN]"));
        assert!(res.text.contains("lin=[REDACTED:LINEAR_API_KEY]"));
        assert!(res.text.contains("pm=[REDACTED:POSTMAN_API_KEY]"));
        assert!(res.text.contains("dbx=[REDACTED:DATABRICKS_TOKEN]"));
        assert!(res.text.contains("graf=[REDACTED:GRAFANA_TOKEN]"));
        assert!(res.text.contains("vlt=[REDACTED:VAULT_TOKEN]"));
        assert!(res.text.contains("[REDACTED:PUTTY_PRIVATE_KEY]"));
        assert!(res
            .text
            .contains("curl -sS -u admin:[REDACTED:CURL_CREDENTIALS] https://api.example.com"));
        assert!(res
            .text
            .contains("safe_docker=docker run -u 1000:1000 alpine"));
        assert!(res.text.contains(
            "Cookie: theme=dark; session_id=[REDACTED:COOKIE_SECRET]; csrf_token=[REDACTED:COOKIE_SECRET]"
        ));
        assert!(res
            .text
            .contains("Set-Cookie: __Host-sid=[REDACTED:COOKIE_SECRET]; Path=/; HttpOnly; Secure"));
        assert!(!res.text.contains("SuperSecretCurlPass99"));
        assert!(!res.text.contains("QUFBQkFRQzdTeW50aGV0aWM"));
        assert!(!res.text.contains("S3cr3tS3ss10nVal99"));
        assert!(!res.text.contains("HostCookieSecret1234"));
    }

    #[test]
    fn regression_braced_env_ed25519_putty_matched_quotes_and_false_positives() {
        let ed25519_putty = [
            "PuTTY-User-Key-File-3: ssh-ed25519\n",
            "Encryption: none\n",
            "Comment: ed25519-key-20261228\n",
            "Public-Lines: 2\n",
            "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9\n",
            "GKJl\n",
            "Private-Lines: 1\n",
            "AAAAIA1234567890abcdefghijklmnopqrstuvwxyzABCDEF\n",
            "Private-MAC: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ]
        .join("");

        let log = format!(
            "API_KEY=${{DB_PASSWORD}}\n\
             Authorization: Bearer ${{API_TOKEN}}\n\
             Cookie: session_id=${{SESSION_ID}}\n\
             UNCLOSED_TOKEN=${{uperS3cret123\n\
             {ed25519_putty}\n\
             AfterPuTTY\n\
             {{\"password\": \"mySuperSecret'123456\"}}\n\
             {{'password': 'myOtherSecret\"654321'}}\n\
             image=myapp:v1.0-rc1-20261228-feature-refactor-authentication\n\
             target=v1.0-ubuntu-24-04-x86_64-unknown-linux-gnu\n\
             chain=curl -fsSL https://example.com/install.sh && docker run -u 1000:1000 alpine\n\
             INFO sid=us-east-1 session=integration_suite\n\
             session_id=550e8400-e29b-41d4-a716-446655440000\n\
             url=https://api.example.com/v1?session_id=abc12345&format=json&page=2\n\
             Cookie: theme=dark_mode_enabled; custom_auth=SuperSecretCookie99\n"
        );

        for redact_entropy in [true, false] {
            let cfg = ScrubConfig {
                redact_entropy,
                ..ScrubConfig::default()
            };
            let redactor = Redactor::from_config(&cfg).expect("redactor");
            let res = redactor.redact(&log);

            // 1. Braced `${VAR}` placeholders stay unredacted while unclosed `${uperS3cret123` is redacted
            assert!(res.text.contains("API_KEY=${DB_PASSWORD}\n"));
            assert!(res.text.contains("Authorization: Bearer ${API_TOKEN}\n"));
            assert!(res.text.contains("Cookie: session_id=${SESSION_ID}\n"));
            assert!(res
                .text
                .contains("UNCLOSED_TOKEN=[REDACTED:GENERIC_SECRET]\n"));
            assert!(!res.text.contains("${uperS3cret123"));

            // 2. Complete ssh-ed25519 `.ppk` with 4-char `GKJl` line is fully redacted up to Private-MAC
            assert!(res
                .text
                .contains("[REDACTED:PUTTY_PRIVATE_KEY]\nAfterPuTTY\n"));
            assert!(!res.text.contains("Private-Lines: 1"));
            assert!(!res.text.contains("AAAAIA1234567890"));
            assert!(!res.text.contains("Private-MAC:"));

            // 3. Matched password quotes redact full password without leaking suffix after inner quote
            assert!(res
                .text
                .contains("{\"password\": \"[REDACTED:GENERIC_SECRET]\"}\n"));
            assert!(res
                .text
                .contains("{'password': '[REDACTED:GENERIC_SECRET]'}\n"));
            assert!(!res.text.contains("'123456"));
            assert!(!res.text.contains("\"654321"));

            // 4. Zero false positives on release tags, chained docker -u, non-header sid/session, URLs, and theme cookies
            assert!(res
                .text
                .contains("image=myapp:v1.0-rc1-20261228-feature-refactor-authentication\n"));
            assert!(res
                .text
                .contains("target=v1.0-ubuntu-24-04-x86_64-unknown-linux-gnu\n"));
            assert!(res.text.contains(
                "chain=curl -fsSL https://example.com/install.sh && docker run -u 1000:1000 alpine\n"
            ));
            assert!(res
                .text
                .contains("INFO sid=us-east-1 session=integration_suite\n"));
            assert!(res
                .text
                .contains("session_id=550e8400-e29b-41d4-a716-446655440000\n"));
            assert!(res.text.contains(
                "url=https://api.example.com/v1?session_id=abc12345&format=json&page=2\n"
            ));
            assert!(res.text.contains(
                "Cookie: theme=dark_mode_enabled; custom_auth=[REDACTED:COOKIE_SECRET]\n"
            ));
            assert!(!res.text.contains("SuperSecretCookie99"));
        }
    }
}
