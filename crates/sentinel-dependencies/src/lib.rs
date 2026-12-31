//! Dependency discovery (Rust, Node.js, Python, Java/Kotlin) and offline advisory matching.
//!
//! Matching only flags dependencies when backed by an explicit advisory record.
//! Never invents vulnerability matches.

use regex::Regex;
use sentinel_core::{
    Advisory, Confidence, Dependency, Ecosystem, Finding, FindingCategory, FindingStatus, Language,
    stable_finding_id,
};
use serde_json::Value;
use std::sync::OnceLock;

/// Parses a supported manifest or lockfile into normalized [`Dependency`] records.
pub fn parse_manifest(file_name: &str, relative_path: &str, content: &str) -> Vec<Dependency> {
    let lower = file_name.to_ascii_lowercase();
    match lower.as_str() {
        "cargo.toml" => parse_cargo_toml(relative_path, content),
        "cargo.lock" => parse_cargo_lock(relative_path, content),
        "package.json" => parse_package_json(relative_path, content),
        "package-lock.json" => parse_package_lock_json(relative_path, content),
        "requirements.txt" => parse_requirements_txt(relative_path, content),
        "pyproject.toml" => parse_pyproject_toml(relative_path, content),
        "pom.xml" => parse_pom_xml(relative_path, content),
        "build.gradle" | "build.gradle.kts" => parse_gradle(relative_path, content),
        _ => Vec::new(),
    }
}

/// Returns true if `file_name` is a manifest or lockfile recognized by this crate.
pub fn is_supported_manifest(file_name: &str) -> bool {
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "requirements.txt"
            | "pyproject.toml"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
    )
}

/// Matches discovered dependencies against verified local advisories.
pub fn match_advisories(dependencies: &[Dependency], advisories: &[Advisory]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for dep in dependencies {
        let dep_norm = normalize_pkg_name(dep.ecosystem, &dep.name);
        for adv in advisories {
            if adv.ecosystem != dep.ecosystem {
                continue;
            }
            if normalize_pkg_name(adv.ecosystem, &adv.package) != dep_norm {
                continue;
            }
            if version_matches_range(&dep.version, &adv.affected_range) {
                let rule_id = adv.id.clone();
                let fix_text = adv
                    .fixed_version
                    .as_deref()
                    .map(|v| format!("Upgrade `{}` to version `{v}` or later.", dep.name))
                    .unwrap_or_else(|| {
                        format!(
                            "Review advisory {} and migrate to a patched version of `{}`.",
                            adv.id, dep.name
                        )
                    });
                let confidence = if adv.verified {
                    Confidence::High
                } else {
                    Confidence::Low
                };
                let provenance = if adv.verified {
                    format!("Verified advisory ({})", adv.source)
                } else {
                    format!(
                        "Unverified advisory ({}) — manual review required",
                        adv.source
                    )
                };
                findings.push(Finding {
                    id: stable_finding_id(&rule_id, &dep.manifest_path, 1, 1),
                    rule_id,
                    rule_name: format!("Vulnerable dependency: {}", dep.name),
                    category: FindingCategory::Dependency,
                    severity: adv.severity,
                    confidence,
                    file_path: dep.manifest_path.clone(),
                    line: 1,
                    column: 1,
                    snippet: format!(
                        "{} @ {} (affected: {})",
                        dep.name, dep.version, adv.affected_range
                    ),
                    description: adv.title.clone(),
                    explanation: format!("{} — {}.", adv.description, provenance),
                    remediation: fix_text,
                    status: FindingStatus::Open,
                    language: Language::Config,
                });
            }
        }
    }
    findings
}

/// Evaluates comma-separated version constraints (`<`, `<=`, `>`, `>=`, `=`).
pub fn version_matches_range(version: &str, range: &str) -> bool {
    let Some(ver) = parse_version_tuple(version) else {
        return false;
    };
    let constraints: Vec<&str> = range
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if constraints.is_empty() {
        return false;
    }
    constraints.into_iter().all(|c| {
        if let Some(target) = c.strip_prefix(">=") {
            parse_version_tuple(target).is_some_and(|t| ver >= t)
        } else if let Some(target) = c.strip_prefix("<=") {
            parse_version_tuple(target).is_some_and(|t| ver <= t)
        } else if let Some(target) = c.strip_prefix('>') {
            parse_version_tuple(target).is_some_and(|t| ver > t)
        } else if let Some(target) = c.strip_prefix('<') {
            parse_version_tuple(target).is_some_and(|t| ver < t)
        } else if let Some(target) = c.strip_prefix("==") {
            parse_version_tuple(target).is_some_and(|t| ver == t)
        } else if let Some(target) = c.strip_prefix('=') {
            parse_version_tuple(target).is_some_and(|t| ver == t)
        } else {
            parse_version_tuple(c).is_some_and(|t| ver == t)
        }
    })
}

fn parse_version_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['^', '~', '=', 'v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .trim();
    if cleaned.is_empty() {
        return None;
    }
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

fn normalize_pkg_name(ecosystem: Ecosystem, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match ecosystem {
        Ecosystem::Python => lower.replace(['_', '.'], "-"),
        _ => lower,
    }
}

fn parse_cargo_toml(path: &str, content: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    let mut section = String::new();
    let inline_re = cargo_inline_re();
    let simple_re = cargo_simple_re();

    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let is_dev = section.ends_with("dev-dependencies");
        if section != "dependencies"
            && section != "dev-dependencies"
            && section != "build-dependencies"
            && !section.ends_with(".dependencies")
            && !section.ends_with(".dev-dependencies")
        {
            continue;
        }
        if let Some(caps) = inline_re.captures(trimmed) {
            out.push(Dependency {
                ecosystem: Ecosystem::Rust,
                name: caps[1].to_string(),
                version: caps[2].to_string(),
                manifest_path: path.to_string(),
                is_dev,
            });
        } else if let Some(caps) = simple_re.captures(trimmed) {
            out.push(Dependency {
                ecosystem: Ecosystem::Rust,
                name: caps[1].to_string(),
                version: caps[2].to_string(),
                manifest_path: path.to_string(),
                is_dev,
            });
        }
    }
    out
}

fn parse_cargo_lock(path: &str, content: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(Dependency {
                    ecosystem: Ecosystem::Rust,
                    name: n,
                    version: v,
                    manifest_path: path.to_string(),
                    is_dev: false,
                });
            }
            in_pkg = true;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name =") {
            name = Some(rest.trim().trim_matches('"').to_string());
        } else if let Some(rest) = trimmed.strip_prefix("version =") {
            version = Some(rest.trim().trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        out.push(Dependency {
            ecosystem: Ecosystem::Rust,
            name: n,
            version: v,
            manifest_path: path.to_string(),
            is_dev: false,
        });
    }
    out
}

fn parse_package_json(path: &str, content: &str) -> Vec<Dependency> {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (section, is_dev) in [("dependencies", false), ("devDependencies", true)] {
        if let Some(map) = val.get(section).and_then(Value::as_object) {
            for (name, ver) in map {
                if let Some(v) = ver.as_str() {
                    out.push(Dependency {
                        ecosystem: Ecosystem::Node,
                        name: name.clone(),
                        version: v.to_string(),
                        manifest_path: path.to_string(),
                        is_dev,
                    });
                }
            }
        }
    }
    out
}

fn parse_package_lock_json(path: &str, content: &str) -> Vec<Dependency> {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = val.get("packages").and_then(Value::as_object) {
        for (key, meta) in packages {
            let Some(name) = key.rsplit("node_modules/").next() else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if let Some(version) = meta.get("version").and_then(Value::as_str) {
                let is_dev = meta.get("dev").and_then(Value::as_bool).unwrap_or(false);
                out.push(Dependency {
                    ecosystem: Ecosystem::Node,
                    name: name.to_string(),
                    version: version.to_string(),
                    manifest_path: path.to_string(),
                    is_dev,
                });
            }
        }
    } else if let Some(deps) = val.get("dependencies").and_then(Value::as_object) {
        for (name, meta) in deps {
            if let Some(version) = meta.get("version").and_then(Value::as_str) {
                let is_dev = meta.get("dev").and_then(Value::as_bool).unwrap_or(false);
                out.push(Dependency {
                    ecosystem: Ecosystem::Node,
                    name: name.clone(),
                    version: version.to_string(),
                    manifest_path: path.to_string(),
                    is_dev,
                });
            }
        }
    }
    out
}

fn parse_requirements_txt(path: &str, content: &str) -> Vec<Dependency> {
    let re = req_re();
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        if let Some(caps) = re.captures(trimmed) {
            out.push(Dependency {
                ecosystem: Ecosystem::Python,
                name: caps[1].to_string(),
                version: caps[2].to_string(),
                manifest_path: path.to_string(),
                is_dev: false,
            });
        }
    }
    out
}

fn parse_pyproject_toml(path: &str, content: &str) -> Vec<Dependency> {
    let quoted_re = pyproject_quoted_re();
    let mut out = Vec::new();
    for caps in quoted_re.captures_iter(content) {
        out.push(Dependency {
            ecosystem: Ecosystem::Python,
            name: caps[1].to_string(),
            version: caps[2].to_string(),
            manifest_path: path.to_string(),
            is_dev: false,
        });
    }
    out
}

fn parse_pom_xml(path: &str, content: &str) -> Vec<Dependency> {
    let re = pom_dep_re();
    let mut out = Vec::new();
    for caps in re.captures_iter(content) {
        let group = caps[1].trim();
        let artifact = caps[2].trim();
        let version = caps[3].trim();
        if version.starts_with("${") {
            continue;
        }
        out.push(Dependency {
            ecosystem: Ecosystem::Java,
            name: format!("{group}:{artifact}"),
            version: version.to_string(),
            manifest_path: path.to_string(),
            is_dev: false,
        });
    }
    out
}

fn parse_gradle(path: &str, content: &str) -> Vec<Dependency> {
    let re = gradle_dep_re();
    let mut out = Vec::new();
    for caps in re.captures_iter(content) {
        let conf = caps[1].to_ascii_lowercase();
        let is_dev = conf.contains("test");
        out.push(Dependency {
            ecosystem: Ecosystem::Java,
            name: format!("{}:{}", &caps[2], &caps[3]),
            version: caps[4].to_string(),
            manifest_path: path.to_string(),
            is_dev,
        });
    }
    out
}

fn cargo_inline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)""#).unwrap()
    })
}

fn cargo_simple_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)""#).unwrap())
}

fn req_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|>|<)\s*([0-9][A-Za-z0-9_.-]*)").unwrap()
    })
}

fn pyproject_quoted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:==|>=|<=|~=|>|<)([0-9][A-Za-z0-9_.-]*)["']"#,
        )
        .unwrap()
    })
}

fn pom_dep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>").unwrap()
    })
}

fn gradle_dep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?m)(implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^:'"]+)['"]"#).unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::Severity;

    #[test]
    fn parses_package_json_and_matches_advisory() {
        let pkg = r#"{ "dependencies": { "lodash": "4.17.19" }, "devDependencies": { "jest": "29.0.0" } }"#;
        let deps = parse_manifest("package.json", "package.json", pkg);
        assert_eq!(deps.len(), 2);

        let adv = Advisory {
            id: "CVE-2021-23337".into(),
            ecosystem: Ecosystem::Node,
            package: "lodash".into(),
            affected_range: "<4.17.21".into(),
            fixed_version: Some("4.17.21".into()),
            severity: Severity::High,
            title: "Command injection in lodash template function".into(),
            description:
                "Versions prior to 4.17.21 are vulnerable to command injection via template.".into(),
            source: "NVD/GHSA".into(),
            verified: true,
        };
        let findings = match_advisories(&deps, &[adv]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CVE-2021-23337");
    }

    #[test]
    fn parses_requirements_txt_and_cargo_toml() {
        let reqs = "requests==2.28.0\n# comment\nPyYAML==5.3.1\n";
        let py_deps = parse_manifest("requirements.txt", "requirements.txt", reqs);
        assert_eq!(py_deps.len(), 2);
        assert_eq!(py_deps[0].name, "requests");

        let cargo = "[dependencies]\nserde = \"1.0.200\"\nchrono = { version = \"0.4.19\", features = [\"serde\"] }\n";
        let rs_deps = parse_manifest("Cargo.toml", "Cargo.toml", cargo);
        assert_eq!(rs_deps.len(), 2);
        assert_eq!(rs_deps[1].name, "chrono");
    }

    #[test]
    fn parses_pom_xml_and_gradle() {
        let pom = "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>";
        let deps = parse_manifest("pom.xml", "pom.xml", pom);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "org.apache.logging.log4j:log4j-core");

        let gradle = r#"implementation("org.apache.logging.log4j:log4j-core:2.14.1")"#;
        let gdeps = parse_manifest("build.gradle.kts", "build.gradle.kts", gradle);
        assert_eq!(gdeps.len(), 1);
        assert_eq!(gdeps[0].version, "2.14.1");
    }

    #[test]
    fn version_range_matching_handles_compound_bounds() {
        assert!(version_matches_range("2.14.1", ">=2.0.0, <2.15.0"));
        assert!(!version_matches_range("2.17.1", ">=2.0.0, <2.15.0"));
        assert!(version_matches_range("^4.17.19", "<4.17.21"));
        assert!(!version_matches_range("4.17.21", "<4.17.21"));
    }
}
