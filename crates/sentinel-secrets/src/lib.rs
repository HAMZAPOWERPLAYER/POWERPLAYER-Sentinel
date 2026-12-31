//! Pattern- and context-aware secret detection with automatic redaction.
//!
//! Full detected secrets are NEVER placed into returned `Finding::snippet` values.

use regex::Regex;
use sentinel_core::{
    Confidence, Finding, FindingCategory, FindingStatus, Language, RuleMetadata, SentinelError,
    Severity, redact_secret, stable_finding_id,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

/// User-defined custom secret detection rule loaded from JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSecretRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub pattern: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub remediation: String,
}

struct BuiltinRule {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    severity: Severity,
    confidence: Confidence,
    pattern: &'static str,
    explanation: &'static str,
    remediation: &'static str,
    check_entropy: bool,
    capture_group: usize,
}

const BUILTIN_SPECS: &[BuiltinRule] = &[
    BuiltinRule {
        id: "SENTINEL-SEC-001",
        name: "AWS Access Key ID",
        description: "Potential hardcoded AWS Access Key ID detected.",
        severity: Severity::Critical,
        confidence: Confidence::High,
        pattern: r"\b(AKIA[0-9A-Z]{16})\b",
        explanation: "Hardcoded AWS access keys grant programmatic access to cloud resources and can be abused if committed to version control.",
        remediation: "Revoke and rotate the key in AWS IAM immediately. Use IAM roles, SSO, or environment/secret-manager injection instead.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-002",
        name: "GitHub Personal Access Token",
        description: "Potential hardcoded GitHub token detected.",
        severity: Severity::Critical,
        confidence: Confidence::High,
        pattern: r"\b(gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{22,})\b",
        explanation: "GitHub tokens can allow unauthorized repository read/write access, CI manipulation, or secret exfiltration.",
        remediation: "Revoke the token in GitHub Settings → Developer settings and replace with fine-grained short-lived secrets in your secret store.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-003",
        name: "Slack API Token",
        description: "Potential hardcoded Slack token detected.",
        severity: Severity::High,
        confidence: Confidence::High,
        pattern: r"\b(xox[baprs]-[A-Za-z0-9-]{16,})\b",
        explanation: "Slack tokens may grant access to workspace messages, channels, and user profiles.",
        remediation: "Rotate the token in the Slack app dashboard and inject it via environment variables or a secret manager.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-004",
        name: "Private Key Material",
        description: "PEM private key header detected in source or configuration.",
        severity: Severity::Critical,
        confidence: Confidence::High,
        pattern: r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)",
        explanation: "Private keys stored in repositories allow impersonation, TLS interception, or unauthorized server access.",
        remediation: "Remove the key from source control, purge it from history, generate a new key pair, and load keys from secure OS/vault storage.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-005",
        name: "Database URL with Embedded Credentials",
        description: "Connection URI contains an inline username and password.",
        severity: Severity::High,
        confidence: Confidence::High,
        pattern: r#"(?i)\b((?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^/\s:@'"]+:[^/\s@'"]+@[^\s'"]+)"#,
        explanation: "Embedding database credentials in connection strings risks exposing privileged data-store access through code leaks or logs.",
        remediation: "Move credentials out of the URI into environment variables, `.env` excluded from Git, or a secrets manager.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-006",
        name: "Cloud API Key (Google AIza format)",
        description: "Potential hardcoded Google/Cloud API key detected.",
        severity: Severity::High,
        confidence: Confidence::High,
        pattern: r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        explanation: "Exposed cloud API keys can lead to unauthorized billing, quota exhaustion, or data access.",
        remediation: "Restrict or rotate the key in Google Cloud Console and store it outside source control.",
        check_entropy: false,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-007",
        name: "Hardcoded API Key or Access Token",
        description: "Potential hardcoded API key, token, or secret assignment detected.",
        severity: Severity::High,
        confidence: Confidence::Medium,
        pattern: r#"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key)\b\s*[:=]\s*['"]([A-Za-z0-9_\-/+=]{16,})['"]"#,
        explanation: "Assigning literal high-entropy tokens to credential variables in source code exposes them to anyone with repository access.",
        remediation: "Read secrets from environment variables or a dedicated secret manager at runtime and rotate any exposed credential.",
        check_entropy: true,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-008",
        name: "Hardcoded Password Assignment",
        description: "Potential hardcoded password literal detected.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        pattern: r#"(?i)\b(?:password|passwd|db[_-]?pass|admin[_-]?pass)\b\s*[:=]\s*['"]([^'"]{8,})['"]"#,
        explanation: "Hardcoded passwords cannot be rotated without code changes and are frequently leaked via source repositories.",
        remediation: "Replace literal passwords with secure runtime configuration or password hashing/secret management.",
        check_entropy: true,
        capture_group: 1,
    },
    BuiltinRule {
        id: "SENTINEL-SEC-009",
        name: "Hardcoded JWT Token",
        description: "Potential hardcoded JSON Web Token (JWT) detected.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        pattern: r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        explanation: "Embedded JWTs may contain sensitive claims or grant active session access if not expired or revoked.",
        remediation: "Remove hardcoded tokens from code and generate short-lived tokens dynamically at authentication time.",
        check_entropy: false,
        capture_group: 1,
    },
];

struct CompiledRule {
    meta: &'static BuiltinRule,
    regex: Regex,
}

fn compiled_builtins() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        BUILTIN_SPECS
            .iter()
            .map(|meta| CompiledRule {
                meta,
                regex: Regex::new(meta.pattern).expect("built-in secret regex must be valid"),
            })
            .collect()
    })
}

/// Compiled secret scanner supporting built-in and custom rules.
pub struct SecretScanner {
    custom_rules: Vec<(CustomSecretRule, Regex)>,
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanner {
    pub fn new() -> Self {
        Self {
            custom_rules: Vec::new(),
        }
    }

    /// Loads custom secret rules from a list of definitions, validating each regex.
    pub fn with_custom_rules(rules: Vec<CustomSecretRule>) -> Result<Self, SentinelError> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            let regex = Regex::new(&rule.pattern).map_err(|e| SentinelError::RuleCompile {
                rule_id: rule.id.clone(),
                message: e.to_string(),
            })?;
            compiled.push((rule, regex));
        }
        Ok(Self {
            custom_rules: compiled,
        })
    }

    /// Returns metadata for all built-in and custom secret rules.
    pub fn rules_metadata(&self) -> Vec<RuleMetadata> {
        let mut out: Vec<RuleMetadata> = BUILTIN_SPECS
            .iter()
            .map(|r| RuleMetadata {
                id: r.id.to_string(),
                name: r.name.to_string(),
                description: r.description.to_string(),
                category: FindingCategory::Secret,
                severity: r.severity,
                confidence: r.confidence,
                languages: Vec::new(), // applies across all text/source files
                explanation: r.explanation.to_string(),
                remediation: r.remediation.to_string(),
            })
            .collect();

        for (r, _) in &self.custom_rules {
            out.push(RuleMetadata {
                id: r.id.clone(),
                name: r.name.clone(),
                description: r.description.clone(),
                category: FindingCategory::Secret,
                severity: r.severity,
                confidence: r.confidence,
                languages: Vec::new(),
                explanation: "Custom secret rule defined by user.".to_string(),
                remediation: r.remediation.clone(),
            });
        }
        out
    }

    /// Scans file content for secrets and returns findings with redacted snippets.
    pub fn scan_content(&self, file_path: &str, content: &str, language: Language) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;

            if line_is_suppressed(line) {
                continue;
            }

            for rule in compiled_builtins() {
                if let Some(caps) = rule.regex.captures(line)
                    && let Some(mat) = caps.get(rule.meta.capture_group)
                {
                    let secret = mat.as_str();
                    if is_false_positive(secret, line, rule.meta.check_entropy) {
                        continue;
                    }
                    let col = mat.start() + 1;
                    findings.push(Finding {
                        id: stable_finding_id(rule.meta.id, file_path, line_no, col),
                        rule_id: rule.meta.id.to_string(),
                        rule_name: rule.meta.name.to_string(),
                        category: FindingCategory::Secret,
                        severity: rule.meta.severity,
                        confidence: rule.meta.confidence,
                        file_path: file_path.to_string(),
                        line: line_no,
                        column: col,
                        snippet: format!("Matched value: {}", redact_secret(secret)),
                        description: rule.meta.description.to_string(),
                        explanation: rule.meta.explanation.to_string(),
                        remediation: rule.meta.remediation.to_string(),
                        status: FindingStatus::Open,
                        language,
                    });
                }
            }

            for (custom, regex) in &self.custom_rules {
                if let Some(mat) = regex.find(line) {
                    let secret = mat.as_str();
                    if is_placeholder(secret) {
                        continue;
                    }
                    let col = mat.start() + 1;
                    findings.push(Finding {
                        id: stable_finding_id(&custom.id, file_path, line_no, col),
                        rule_id: custom.id.clone(),
                        rule_name: custom.name.clone(),
                        category: FindingCategory::Secret,
                        severity: custom.severity,
                        confidence: custom.confidence,
                        file_path: file_path.to_string(),
                        line: line_no,
                        column: col,
                        snippet: format!("Matched value: {}", redact_secret(secret)),
                        description: custom.description.clone(),
                        explanation: "Matched user-defined custom secret rule.".to_string(),
                        remediation: custom.remediation.clone(),
                        status: FindingStatus::Open,
                        language,
                    });
                }
            }
        }

        findings
    }
}

/// Returns metadata for built-in secret rules.
pub fn builtin_rules_metadata() -> Vec<RuleMetadata> {
    SecretScanner::new().rules_metadata()
}

fn line_is_suppressed(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("sentinel:ignore") || lower.contains("nosecret")
}

fn is_false_positive(secret: &str, line: &str, check_entropy: bool) -> bool {
    if is_placeholder(secret) {
        return true;
    }
    let lower_line = line.to_ascii_lowercase();
    if lower_line.contains("process.env.")
        || lower_line.contains("os.environ")
        || lower_line.contains("env::var(")
        || lower_line.contains("std::env::var")
    {
        return true;
    }
    if check_entropy && shannon_entropy(secret) < 2.6 {
        return true;
    }
    false
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("${") || (lower.starts_with('<') && lower.ends_with('>')) {
        return true;
    }
    const MARKERS: &[&str] = &[
        "your_api_key",
        "your-api-key",
        "your_token",
        "your_password",
        "changeme",
        "change_me",
        "replace_me",
        "xxxxxxxx",
        "00000000",
        "placeholder",
        "dummy_value",
        "example_key",
        "todo_secret",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

/// Computes Shannon entropy (bits per character) to filter repetitive low-entropy literals.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = c as f64 / total_f;
        acc - p * p.log2()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_fake_aws_key_and_redacts() {
        let scanner = SecretScanner::new();
        // Constructed dynamically as a fake test fixture matching the AKIA format.
        let fake_key = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let content = format!("let key = \"{fake_key}\";\n");
        let findings = scanner.scan_content("config.rs", &content, Language::Rust);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SENTINEL-SEC-001");
        assert!(!findings[0].snippet.contains(&fake_key));
        assert!(findings[0].snippet.contains("REDACTED"));
    }

    #[test]
    fn detects_fake_github_token() {
        let scanner = SecretScanner::new();
        let fake_tok = format!("{}_{}", "ghp", "1234567890abcdefABCDEF1234567890abcd");
        let content = format!("token = \"{fake_tok}\"\n");
        let findings = scanner.scan_content("ci.yml", &content, Language::Config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SENTINEL-SEC-002");
        assert!(!findings[0].snippet.contains(&fake_tok));
    }

    #[test]
    fn detects_private_key_header() {
        let scanner = SecretScanner::new();
        let header = format!("-----BEGIN {}-----", "RSA PRIVATE KEY");
        let findings = scanner.scan_content("key.pem", &header, Language::Config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SENTINEL-SEC-004");
    }

    #[test]
    fn suppresses_placeholders_and_ignore_markers() {
        let scanner = SecretScanner::new();
        let content = "\
api_key = \"your_api_key_placeholder_here\"
password = \"changeme_please_123\"
db_pass = \"S3cure!Random#Val99\" // sentinel:ignore
";
        let findings = scanner.scan_content("app.py", content, Language::Python);
        assert!(
            findings.is_empty(),
            "expected no findings, got {findings:?}"
        );
    }

    #[test]
    fn supports_custom_rules() {
        let custom = CustomSecretRule {
            id: "CUSTOM-001".into(),
            name: "Internal Fake Token".into(),
            description: "Matches internal test token prefix.".into(),
            pattern: r"\b(PPSENTINEL_[A-Z0-9]{12})\b".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            remediation: "Remove token.".into(),
        };
        let scanner = SecretScanner::with_custom_rules(vec![custom]).unwrap();
        let findings =
            scanner.scan_content("test.txt", "PPSENTINEL_ABCD1234EFGH", Language::Unknown);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CUSTOM-001");
    }

    #[test]
    fn detects_db_url_with_credentials() {
        let scanner = SecretScanner::new();
        let fake_url = "postgres://demo_user:FakePass9876@localhost:5432/appdb";
        let findings = scanner.scan_content(
            ".env",
            &format!("DATABASE_URL={fake_url}"),
            Language::Config,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SENTINEL-SEC-005");
        assert!(!findings[0].snippet.contains("FakePass9876"));
    }
}
