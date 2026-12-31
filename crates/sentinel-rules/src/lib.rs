//! Modular static-analysis vulnerability detection engine.
//!
//! Covers the 10 initial Sentinel vulnerability categories with language scoping,
//! single-line comment filtering, and safe-pattern suppression to reduce false positives.

use regex::Regex;
use sentinel_core::{
    Confidence, Finding, FindingCategory, FindingStatus, Language, RuleMetadata, Severity,
    stable_finding_id,
};
use std::sync::OnceLock;

struct VulnRuleSpec {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    severity: Severity,
    confidence: Confidence,
    languages: &'static [Language],
    pattern: &'static str,
    safe_patterns: &'static [&'static str],
    explanation: &'static str,
    remediation: &'static str,
}

const RULE_SPECS: &[VulnRuleSpec] = &[
    VulnRuleSpec {
        id: "SENTINEL-VULN-001",
        name: "SQL Injection Risk",
        description: "Dynamic SQL query appears to be built via string interpolation or concatenation.",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
        ],
        pattern: r#"(?i)(?:execute|query|raw|prepare|cursor\.execute)\s*\(\s*(?:f?['"].*(?:SELECT|INSERT|UPDATE|DELETE).*['"]\s*\+|format!\s*\(\s*['"].*(?:SELECT|INSERT|UPDATE|DELETE)|f['"].*(?:SELECT|INSERT|UPDATE|DELETE).*\{|`.*(?:SELECT|INSERT|UPDATE|DELETE).*\$\{)"#,
        safe_patterns: &["params!", "prepared", "sentinel:ignore"],
        explanation: "Constructing SQL statements by concatenating or interpolating untrusted values allows attackers to alter query structure and read or modify database contents.",
        remediation: "Use parameterized queries (prepared statements with bound placeholders such as `?`, `$1`, or ORM query builders).",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-002",
        name: "Command Injection Risk",
        description: "Process execution invokes a shell or formats dynamic input directly into command arguments.",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
            Language::Shell,
        ],
        pattern: r#"(?i)(?:os\.system\s*\(|subprocess\.(?:Popen|run|call)\s*\(.*shell\s*=\s*True|child_process\.exec\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()"#,
        safe_patterns: &["shell=False", "sentinel:ignore"],
        explanation: "Passing untrusted input through a shell interpreter allows attackers to inject arbitrary shell metacharacters and execute commands.",
        remediation: "Invoke executables directly with an argument array (no shell), strictly validate inputs, and apply least-privilege execution.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-003",
        name: "Path Traversal Risk",
        description: "File path operation concatenates user-controlled input with a directory path.",
        severity: Severity::High,
        confidence: Confidence::Low,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
        ],
        pattern: r#"(?i)(?:fs\.readFile(?:Sync)?|open|File::open|PathBuf::from|sendFile)\s*\([^)]*(?:req\.(?:query|params|body)|user_path|filename\s*\+|\.\./)"#,
        safe_patterns: &[
            "canonicalize",
            "path.basename",
            "os.path.basename",
            "sentinel:ignore",
        ],
        explanation: "Joining unvalidated user input with filesystem paths can let attackers escape the intended root directory using `../` sequences.",
        remediation: "Canonicalize the resolved path and verify it starts with the allowed base directory, or restrict input to an allow-list.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-004",
        name: "Unsafe Deserialization",
        description: "Detected deserialization API capable of executing arbitrary code on untrusted data.",
        severity: Severity::High,
        confidence: Confidence::High,
        languages: &[
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::JavaScript,
            Language::TypeScript,
        ],
        pattern: r#"\b(?:pickle\.loads?\s*\(|yaml\.load\s*\(|ObjectInputStream\s*\(|marshal\.loads?\s*\()"#,
        safe_patterns: &["SafeLoader", "safe_load", "sentinel:ignore"],
        explanation: "Unsafe deserializers instantiate arbitrary types or invoke gadget chains during parsing, enabling remote code execution.",
        remediation: "Use safe formats (JSON) or safe loaders (`yaml.safe_load`, `yaml.load(..., Loader=yaml.SafeLoader)`), and validate schemas strictly.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-005",
        name: "Insecure Cryptography",
        description: "Usage of broken or deprecated cryptographic algorithm (MD5, SHA-1, DES, RC4, or ECB).",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
        ],
        pattern: r#"(?i)\b(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1|SHA1)['"]|AES/ECB/|DES/ECB/|RC4)\b"#,
        safe_patterns: &["usedforsecurity=False", "checksum", "sentinel:ignore"],
        explanation: "MD5, SHA-1, DES, RC4, and ECB mode are cryptographically weak and vulnerable to collision or plaintext-leakage attacks.",
        remediation: "Use modern primitives: SHA-256/SHA-3 for integrity, Argon2id/scrypt/bcrypt for passwords, and AES-256-GCM or ChaCha20-Poly1305 for encryption.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-006",
        name: "Insecure TLS Configuration",
        description: "TLS certificate verification appears to be disabled.",
        severity: Severity::High,
        confidence: Confidence::High,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
        ],
        pattern: r#"(?i)(?:danger_accept_invalid_certs\s*\(\s*true\s*\)|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)"#,
        safe_patterns: &["sentinel:ignore"],
        explanation: "Disabling certificate verification exposes connections to man-in-the-middle interception and credential theft.",
        remediation: "Keep TLS certificate and hostname verification enabled. Configure custom CA bundles explicitly when using internal certificates.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-007",
        name: "Dangerous Shell or Dynamic Code Execution",
        description: "Invocation of dynamic code evaluation (`eval`/`exec`) or inline shell string execution.",
        severity: Severity::High,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Shell,
        ],
        pattern: r#"(?i)(?:\beval\s*\(|new\s+Function\s*\(|Command::new\s*\(\s*['"](?:sh|bash|cmd)['"]\s*\)\.arg\s*\(\s*['"](?:-c|/C)['"]\s*\))"#,
        safe_patterns: &["sentinel:ignore"],
        explanation: "Evaluating dynamic strings as code or passing strings to `sh -c` / `cmd /C` creates code-injection attack surfaces.",
        remediation: "Replace `eval` with structured parsing/data lookup and invoke commands directly with explicit argument vectors.",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-008",
        name: "Unsafe Temporary File Handling",
        description: "Predictable temporary file path or insecure `mktemp` API usage detected.",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Go,
            Language::Shell,
        ],
        pattern: r#"(?i)(?:tempfile\.mktemp\s*\(|['"]/tmp/[A-Za-z0-9_.-]+['"])"#,
        safe_patterns: &["NamedTemporaryFile", "mkdtemp", "sentinel:ignore"],
        explanation: "Predictable paths in shared temporary directories are vulnerable to symlink races and unauthorized file tampering.",
        remediation: "Use atomic, randomly named temp-file APIs with restrictive permissions (e.g. `tempfile` crate in Rust, `NamedTemporaryFile` in Python).",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-009",
        name: "Insecure File Permissions",
        description: "World-writable/world-executable permission mode (`0777` / `chmod 777`) detected.",
        severity: Severity::Medium,
        confidence: Confidence::High,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Go,
            Language::Shell,
            Language::Config,
        ],
        pattern: r"(?i)(?:chmod\s+(?:-R\s+)?0?777\b|0o777\b|set_mode\s*\(\s*0o?777\s*\)|chmodSync\s*\([^,]+,\s*0o?777)",
        safe_patterns: &["sentinel:ignore"],
        explanation: "Granting read, write, and execute permissions to all local users enables tampering and privilege escalation.",
        remediation: "Apply least-privilege permissions (for example `0600` for secrets/keys, `0644` for public files, `0755` for directories/executables).",
    },
    VulnRuleSpec {
        id: "SENTINEL-VULN-010",
        name: "Authentication / Authorization Misconfiguration",
        description: "Potential insecure auth fallback, disabled auth check, or overly permissive access rule.",
        severity: Severity::High,
        confidence: Confidence::Medium,
        languages: &[
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
            Language::Java,
            Language::Kotlin,
            Language::Go,
        ],
        pattern: r#"(?i)(?:auth[_-]?enabled\s*[:=]\s*false|disable[_-]?auth\s*[:=]\s*true|jwt\.sign\s*\([^)]*['"](?:secret|dev|changeme|default)['"]|\.permitAll\s*\(\s*\))"#,
        safe_patterns: &["test", "sentinel:ignore"],
        explanation: "Disabled authentication controls, weak fallback JWT secrets, or blanket `permitAll()` rules can expose sensitive endpoints.",
        remediation: "Enforce authentication and role-based authorization by default, and require cryptographically strong signing keys from secure config.",
    },
];

struct CompiledVulnRule {
    spec: &'static VulnRuleSpec,
    regex: Regex,
}

fn compiled_rules() -> &'static [CompiledVulnRule] {
    static RULES: OnceLock<Vec<CompiledVulnRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        RULE_SPECS
            .iter()
            .map(|spec| CompiledVulnRule {
                spec,
                regex: Regex::new(spec.pattern)
                    .expect("built-in vulnerability regex must be valid"),
            })
            .collect()
    })
}

/// Returns metadata for all built-in vulnerability rules.
pub fn all_rules() -> Vec<RuleMetadata> {
    RULE_SPECS
        .iter()
        .map(|s| RuleMetadata {
            id: s.id.to_string(),
            name: s.name.to_string(),
            description: s.description.to_string(),
            category: FindingCategory::Vulnerability,
            severity: s.severity,
            confidence: s.confidence,
            languages: s.languages.to_vec(),
            explanation: s.explanation.to_string(),
            remediation: s.remediation.to_string(),
        })
        .collect()
}

/// Runs all applicable vulnerability detection rules against `content`.
pub fn scan_content(file_path: &str, content: &str, language: Language) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rules = compiled_rules();

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if is_comment_line(trimmed, language) {
            continue;
        }
        let lower_line = line.to_ascii_lowercase();
        let line_no = idx + 1;

        for rule in rules {
            if !rule.spec.languages.is_empty() && !rule.spec.languages.contains(&language) {
                continue;
            }
            if rule
                .spec
                .safe_patterns
                .iter()
                .any(|p| lower_line.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }
            if let Some(mat) = rule.regex.find(line) {
                let col = mat.start() + 1;
                let snippet = truncate_snippet(trimmed, 140);
                findings.push(Finding {
                    id: stable_finding_id(rule.spec.id, file_path, line_no, col),
                    rule_id: rule.spec.id.to_string(),
                    rule_name: rule.spec.name.to_string(),
                    category: FindingCategory::Vulnerability,
                    severity: rule.spec.severity,
                    confidence: rule.spec.confidence,
                    file_path: file_path.to_string(),
                    line: line_no,
                    column: col,
                    snippet,
                    description: rule.spec.description.to_string(),
                    explanation: rule.spec.explanation.to_string(),
                    remediation: rule.spec.remediation.to_string(),
                    status: FindingStatus::Open,
                    language,
                });
            }
        }
    }

    findings
}

fn is_comment_line(trimmed: &str, language: Language) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    match language {
        Language::Python | Language::Shell | Language::Config => trimmed.starts_with('#'),
        _ => {
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with('#')
        }
    }
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_rule(findings: &[Finding], id: &str) -> bool {
        findings.iter().any(|f| f.rule_id == id)
    }

    #[test]
    fn rule_001_sql_injection_positive_and_negative() {
        let pos = r#"cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")"#;
        let neg = r#"cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))"#;
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-001"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-001"
        ));
    }

    #[test]
    fn rule_002_command_injection_positive_and_negative() {
        let pos = "subprocess.run(cmd, shell=True)";
        let neg = "subprocess.run(['ls', '-la'], shell=False)";
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-002"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-002"
        ));
    }

    #[test]
    fn rule_003_path_traversal_positive_and_negative() {
        let pos = "fs.readFile(req.params.file)";
        let neg = "fs.readFile(path.basename(req.params.file))";
        assert!(has_rule(
            &scan_content("a.js", pos, Language::JavaScript),
            "SENTINEL-VULN-003"
        ));
        assert!(!has_rule(
            &scan_content("a.js", neg, Language::JavaScript),
            "SENTINEL-VULN-003"
        ));
    }

    #[test]
    fn rule_004_unsafe_deserialization_positive_and_negative() {
        let pos = "data = yaml.load(raw)";
        let neg = "data = yaml.load(raw, Loader=yaml.SafeLoader)";
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-004"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-004"
        ));
    }

    #[test]
    fn rule_005_insecure_crypto_positive_and_negative() {
        let pos = "h = hashlib.md5(pw)";
        let neg = "h = hashlib.md5(data, usedforsecurity=False)";
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-005"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-005"
        ));
    }

    #[test]
    fn rule_006_insecure_tls_positive_and_negative() {
        let pos = "let client = Client::builder().danger_accept_invalid_certs(true);";
        let neg = "// danger_accept_invalid_certs(true) is forbidden";
        assert!(has_rule(
            &scan_content("a.rs", pos, Language::Rust),
            "SENTINEL-VULN-006"
        ));
        assert!(!has_rule(
            &scan_content("a.rs", neg, Language::Rust),
            "SENTINEL-VULN-006"
        ));
    }

    #[test]
    fn rule_007_dangerous_shell_positive_and_negative() {
        let pos = "const out = eval(userInput);";
        let neg = "const out = JSON.parse(userInput);";
        assert!(has_rule(
            &scan_content("a.js", pos, Language::JavaScript),
            "SENTINEL-VULN-007"
        ));
        assert!(!has_rule(
            &scan_content("a.js", neg, Language::JavaScript),
            "SENTINEL-VULN-007"
        ));
    }

    #[test]
    fn rule_008_unsafe_temp_positive_and_negative() {
        let pos = "p = tempfile.mktemp()";
        let neg = "p = tempfile.NamedTemporaryFile(delete=True)";
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-008"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-008"
        ));
    }

    #[test]
    fn rule_009_insecure_perms_positive_and_negative() {
        let pos = "chmod 777 /var/app/config";
        let neg = "chmod 600 /var/app/config";
        assert!(has_rule(
            &scan_content("run.sh", pos, Language::Shell),
            "SENTINEL-VULN-009"
        ));
        assert!(!has_rule(
            &scan_content("run.sh", neg, Language::Shell),
            "SENTINEL-VULN-009"
        ));
    }

    #[test]
    fn rule_010_auth_misconfig_positive_and_negative() {
        let pos = "auth_enabled = false";
        let neg = "auth_enabled = true";
        assert!(has_rule(
            &scan_content("a.py", pos, Language::Python),
            "SENTINEL-VULN-010"
        ));
        assert!(!has_rule(
            &scan_content("a.py", neg, Language::Python),
            "SENTINEL-VULN-010"
        ));
    }
}
