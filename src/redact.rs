//! Comprehensive regex and Shannon-entropy secret redaction engine.
//!
//! Redacts API keys, cloud credentials, AI provider keys, VCS/package tokens, JWTs, PEM private
//! keys, HTTP `Authorization` headers, database URL passwords, sensitive query parameters,
//! generic secret assignments, custom user regexes, and high-entropy secrets while minimizing
//! false positives on file paths, UUIDs, git SHAs, digests, and code identifiers.

use crate::config::{RedactStyle, ScrubConfig, ScrubError};
use regex::Regex;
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
        // 1. Multi-line PEM private keys (complete, head-truncated, or tail-truncated)
        (
            "PRIVATE_KEY",
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?:\r?\n(?:[A-Za-z0-9+/=]{16,}|Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*|[ \t]*))+)",
            None,
            false,
        ),
        (
            "PRIVATE_KEY",
            r"(?:[A-Za-z0-9+/=]{16,}\r?\n)+-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
            None,
            false,
        ),
        // 2. AI / LLM provider API keys (Anthropic before OpenAI due to `sk-` prefix)
        (
            "ANTHROPIC_KEY",
            r"\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_\-]{20,}\b",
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
        // 3. Cloud providers (AWS, Google Cloud / Firebase, Azure, DigitalOcean)
        (
            "AWS_ACCESS_KEY",
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b",
            None,
            false,
        ),
        (
            "AWS_SECRET_KEY",
            r#"(?i)\b(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"#,
            Some(1),
            true,
        ),
        (
            "AWS_SESSION_TOKEN",
            r#"(?i)\baws_session_token\s*[:=]\s*['"]?([A-Za-z0-9/+=]{60,})['"]?"#,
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
        // 4. VCS & package registries (GitHub, GitLab, npm, PyPI, Crates.io)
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
        // 5. Payments, messaging & SaaS (Stripe, Slack, Discord, SendGrid, Mailgun, Supabase)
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
            "SENDGRID_KEY",
            r"\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b",
            None,
            false,
        ),
        ("MAILGUN_KEY", r"\bkey-[0-9a-zA-Z]{32}\b", None, false),
        // 6. JWT tokens (three Base64URL segments starting with eyJ)
        (
            "JWT_TOKEN",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            None,
            false,
        ),
        // 7. Database & URL embedded passwords (preserves protocol, optional user, and host)
        (
            "URL_CREDENTIALS",
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?|ftp|sftp)://[^:\s/@]*:([^\s/]{4,})@",
            Some(1),
            true,
        ),
        // 8. HTTP Authorization headers (plain headers or JSON-formatted; preserves name and scheme)
        (
            "AUTH_HEADER",
            r#"(?i)["']?\bAuthorization["']?\s*:\s*["']?(?:Bearer|Basic|Token|ApiKey|Digest)\s+([^\s"',;}\]]{8,})"#,
            Some(1),
            true,
        ),
        // 9. Sensitive URL query parameters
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

/// Catch-all secret key-value assignment rule (runs after specific signatures and user custom rules).
static GENERIC_SECRET_RULE: LazyLock<BuiltinRule> = LazyLock::new(|| {
    BuiltinRule {
    name: "GENERIC_SECRET",
    regex: Regex::new(
        r#"(?i)(?:["']?(?:[A-Z0-9_-]*?(?:API[_-]?KEY|SECRET(?:[_-]?KEY)?|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|PASSWORD|PASSWD|WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|BEARER[_-]?TOKEN|DB[_-]?PASS(?:WORD)?|TOKEN))["']?\s*(?:=|:)\s*['"]?|--(?:token|api-key|secret|password|auth-token)(?:=|\s+)['"]?)([^\s'",;}\]]{8,})"#,
    )
    .expect("valid generic secret regex"),
    secret_group: Some(1),
    skip_placeholders: true,
}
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

impl Redactor {
    /// Compiles a new [`Redactor`] from [`ScrubConfig`].
    pub fn from_config(config: &ScrubConfig) -> Result<Self, ScrubError> {
        config.validate()?;

        let mut custom_rules = Vec::with_capacity(config.custom_rules.len());
        for rule in &config.custom_rules {
            let regex = Regex::new(&rule.pattern).map_err(|source| ScrubError::InvalidRegex {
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
            let regex = Regex::new(pattern).map_err(|source| ScrubError::InvalidRegex {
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

        // When ANSI sequences are still present (e.g., `--preset redact-only` or `--no-ansi`),
        // scan an ANSI-stripped view so SGR codes ending in `m` never break `\b` word boundaries
        // or entropy tokenization, then map matched spans back onto `input` to preserve styling.
        let stripped_with_map = if input.as_bytes().contains(&0x1B) || input.contains('\u{009B}') {
            Some(crate::ansi::strip_ansi_with_byte_map(input))
        } else {
            None
        };
        let scan_input: &str = stripped_with_map
            .as_ref()
            .map_or(input, |(stripped, _)| stripped.as_str());

        let mut spans: Vec<SpanReplacement> = Vec::new();

        // Pre-record existing `[REDACTED...]` markers as protected spans so re-scrubbing is idempotent.
        let mut occupied = OccupiedSpans::default();
        if scan_input.contains("[REDACTED") {
            for m in ALREADY_REDACTED_RE.find_iter(scan_input) {
                occupied.insert(m.start(), m.end());
            }
        }

        // 1. Built-in regex rules (highest specificity first).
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
                    || (rule.skip_placeholders && is_obvious_placeholder(secret))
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
        {
            let rule = &*GENERIC_SECRET_RULE;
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
                    || (rule.skip_placeholders && is_obvious_placeholder(secret))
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

        if spans.is_empty() {
            return RedactOutput {
                text: input.to_string(),
                total_redactions: 0,
                redactions_by_rule: BTreeMap::new(),
                findings: Vec::new(),
            };
        }

        if let Some((_, ref byte_map)) = stripped_with_map {
            for span in &mut spans {
                if span.start < span.end && span.end <= byte_map.len() {
                    span.start = byte_map[span.start];
                    span.end = byte_map[span.end - 1] + 1;
                }
            }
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
            if span.start < cursor {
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

    fn is_allowlisted(&self, candidate: &str) -> bool {
        self.allowlist.iter().any(|re| re.is_match(candidate))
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

                if candidate.len() < self.min_entropy_length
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
            // Skip standard 40-char git SHA-1 and 64-char SHA-256 unless mixed case or unusual length
            if token.len() == 40 || token.len() == 64 {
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
    // High-entropy tokens with mixed upper/lower/digits and no common file extension are
    // likely raw Base64 secrets containing `/` characters rather than relative paths.
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    if token.len() >= 24 && has_upper && has_lower && has_digit && shannon_entropy(token) >= 4.5 {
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

fn is_obvious_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('$')
        || trimmed.starts_with("${")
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
    matches!(
        lower.as_str(),
        "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "undefined"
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
    ) || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("example_")
        || lower.starts_with("dummy_")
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
}
