//! Each component's known vulnerabilities: its Go modules, and the Go standard library of the release it was built
//! with, held against Go's vulnerability database (its OSV records, `data/osv/*.json` in `go.googlesource.com/vulndb`),
//! offline, given as files.
//!
//! The match is at the module: a module whose version is in an advisory's affected range, whether or not the binary
//! links the vulnerable functions. Go's own `govulncheck` also reads which symbols a binary holds; this does not yet,
//! so a finding may be one the binary cannot reach, and says so.

use std::cmp::Ordering;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::inventory::Inventory;

/// An advisory, as much of it as the judgement needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub affected: Vec<Affected>,
}

/// A package an advisory affects, and the version ranges it affects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Affected {
    /// A module path, or `stdlib` for Go's standard library.
    pub package: String,
    /// Each range's events, in the order the record gives them.
    pub ranges: Vec<Vec<Event>>,
}

/// A point in an affected range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
}

/// A component found vulnerable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vulnerability {
    pub program: String,
    /// The module, or `stdlib`.
    pub package: String,
    pub version: String,
    pub advisory: String,
    pub aliases: Vec<String>,
    pub summary: String,
    /// The version that fixes it, in the range this version is in, where the advisory names one.
    pub fixed: Option<String>,
}

/// Every advisory in `dir`: its `*.json` files, or those of `dir/data/osv` when `dir` is the database's repository.
pub fn load(dir: &Path) -> Result<Vec<Advisory>> {
    let osv = dir.join("data").join("osv");
    let dir = if osv.is_dir() { osv } else { dir.to_path_buf() };
    let mut advisories = Vec::new();
    for entry in
        std::fs::read_dir(&dir).with_context(|| format!("cannot read {}", dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json") {
            let text = std::fs::read_to_string(&path)?;
            if let Some(a) = advisory_from(&text) {
                advisories.push(a);
            }
        }
    }
    advisories.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(advisories)
}

/// An advisory from its OSV record's text; none when it is not one, or affects nothing in the Go ecosystem.
pub fn advisory_from(text: &str) -> Option<Advisory> {
    let json: Value = serde_json::from_str(text).ok()?;
    let text_of = |v: &Value| v.as_str().unwrap_or("").to_string();
    let affected: Vec<Affected> = json["affected"]
        .as_array()?
        .iter()
        .filter(|a| a["package"]["ecosystem"].as_str() == Some("Go"))
        .map(|a| Affected {
            package: text_of(&a["package"]["name"]),
            ranges: a["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["type"].as_str() == Some("SEMVER"))
                .map(|r| {
                    r["events"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| {
                            let at = |k: &str| e[k].as_str().map(str::to_string);
                            at("introduced")
                                .map(Event::Introduced)
                                .or_else(|| at("fixed").map(Event::Fixed))
                                .or_else(|| at("last_affected").map(Event::LastAffected))
                        })
                        .collect()
                })
                .collect(),
        })
        .collect();
    if affected.is_empty() {
        return None;
    }
    Some(Advisory {
        id: text_of(&json["id"]),
        aliases: json["aliases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(str::to_string))
            .collect(),
        summary: text_of(&json["summary"]),
        affected,
    })
}

/// Every vulnerability of the inventory's components: each module, and each Go program's standard library, against
/// each advisory. A main module recorded as `(devel)` (built from a source tree, as Nix builds) is judged at the version
/// its store path names.
pub fn judge(inventory: &Inventory, advisories: &[Advisory]) -> Vec<Vulnerability> {
    let mut found = Vec::new();
    for c in &inventory.components {
        let mut packages: Vec<(String, String)> = c
            .modules
            .iter()
            .map(|m| (m.path.clone(), m.version.clone()))
            .collect();
        if let Some(main) = &c.main {
            let version = if main.version == "(devel)" {
                c.version.clone().unwrap_or_default()
            } else {
                main.version.clone()
            };
            if !version.is_empty() {
                packages.push((main.path.clone(), version));
            }
        }
        if let Some(go) = c.go.as_deref().and_then(go_release) {
            packages.push(("stdlib".to_string(), go));
        }
        for (package, version) in packages {
            for a in advisories {
                for affected in a.affected.iter().filter(|x| x.package == package) {
                    if let Some(fixed) = affected.ranges.iter().find_map(|r| affects(r, &version)) {
                        found.push(Vulnerability {
                            program: c.program.clone(),
                            package: package.clone(),
                            version: version.clone(),
                            advisory: a.id.clone(),
                            aliases: a.aliases.clone(),
                            summary: a.summary.clone(),
                            fixed,
                        });
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| {
        (&a.program, &a.advisory, &a.package).cmp(&(&b.program, &b.advisory, &b.package))
    });
    found.dedup();
    found
}

/// Whether `version` is in the range `events` describe, as OSV defines it (the events swept in version order:
/// affected from an introduction, unaffected from a fix, unaffected past a last affected version): when it is, the fix
/// that ends its part of the range, if there is one.
pub fn affects(events: &[Event], version: &str) -> Option<Option<String>> {
    let v = Version::parse(version)?;
    let mut sorted: Vec<(Version, &Event)> = events
        .iter()
        .filter_map(|e| {
            let at = match e {
                Event::Introduced(x) | Event::Fixed(x) | Event::LastAffected(x) => x,
            };
            Some((Version::parse(at)?, e))
        })
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut affected = false;
    let mut next_fix = None;
    for (at, e) in &sorted {
        match e {
            Event::Introduced(_) if *at <= v => affected = true,
            Event::Fixed(_) if *at <= v => affected = false,
            Event::LastAffected(_) if *at < v => affected = false,
            Event::Fixed(x) if *at > v && affected => {
                next_fix = Some(x.clone());
                break;
            }
            _ if *at > v => break,
            _ => {}
        }
    }
    affected.then_some(next_fix)
}

/// The standard library's version a Go release names (`go1.26.10` is `1.26.10`, `go1.26` is `1.26.0`, `go1.26rc1` is
/// `1.26.0-rc.1`), as Go's vulnerability database writes it.
pub fn go_release(go: &str) -> Option<String> {
    let v = go.split_whitespace().next()?.strip_prefix("go")?;
    let (numbers, pre) = match v.find(|c: char| c.is_ascii_alphabetic()) {
        Some(i) => (&v[..i], Some(&v[i..])),
        None => (v, None),
    };
    let mut parts: Vec<&str> = numbers.split('.').collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    let base = parts[..3].join(".");
    Some(match pre {
        Some(p) => {
            let (tag, n) = p.split_at(p.find(|c: char| c.is_ascii_digit()).unwrap_or(p.len()));
            if n.is_empty() {
                format!("{base}-{tag}")
            } else {
                format!("{base}-{tag}.{n}")
            }
        }
        None => base,
    })
}

/// A semantic version as Go and OSV compare them: `major.minor.patch`, an optional prerelease, build metadata ignored,
/// a leading `v` allowed; `0` alone is the least version (an introduction at the beginning).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// `0`, OSV's "from the very beginning": below every version.
    pub least: bool,
    pub numbers: (u64, u64, u64),
    pub prerelease: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.strip_prefix('v').unwrap_or(text);
        if text == "0" {
            return Some(Version {
                least: true,
                numbers: (0, 0, 0),
                prerelease: Vec::new(),
            });
        }
        let text = text.split('+').next()?;
        let (core, pre) = match text.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (text, None),
        };
        let mut n = core.split('.').map(|x| x.parse::<u64>().ok());
        let numbers = (n.next()??, n.next()??, n.next()??);
        if n.next().is_some() {
            return None;
        }
        let prerelease = match pre {
            Some(p) if p.is_empty() || p.split('.').any(str::is_empty) => return None,
            Some(p) => p.split('.').map(str::to_string).collect(),
            None => Vec::new(),
        };
        Some(Version {
            least: false,
            numbers,
            prerelease,
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        // `0` is below every version, and only equal to itself.
        other
            .least
            .cmp(&self.least)
            .then_with(|| self.numbers.cmp(&other.numbers))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => {
                        for (a, b) in self.prerelease.iter().zip(&other.prerelease) {
                            let o = match (a.parse::<u64>(), b.parse::<u64>()) {
                                (Ok(x), Ok(y)) => x.cmp(&y),
                                (Ok(_), Err(_)) => Ordering::Less,
                                (Err(_), Ok(_)) => Ordering::Greater,
                                (Err(_), Err(_)) => a.cmp(b),
                            };
                            if o != Ordering::Equal {
                                return o;
                            }
                        }
                        self.prerelease.len().cmp(&other.prerelease.len())
                    }
                },
            )
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gobuild::Module;
    use crate::inventory::Component;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn versions_order_as_semantic_versioning_says() {
        assert!(v("1.2.3") < v("1.2.4") && v("1.2.4") < v("1.10.0"));
        assert!(
            v("1.0.0-rc.1") < v("1.0.0"),
            "a prerelease before its release"
        );
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1") && v("1.0.0-alpha.1") < v("1.0.0-beta"));
        assert!(
            v("1.0.0-2") < v("1.0.0-10") && v("1.0.0-10") < v("1.0.0-a"),
            "numbers before words"
        );
        assert!(
            v("0.0.0-20240101000000-abcdef123456") < v("0.1.0"),
            "a pseudo-version"
        );
        assert_eq!(
            v("v2.0.0+incompatible"),
            v("2.0.0"),
            "build metadata ignored"
        );
        assert!(v("0") < v("0.0.0") && v("0") < v("0.0.0-0"));
        for bad in ["1.2", "1.2.3.4", "1.2.x", "1.2.3-", "1.2.3-a..b"] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn go_releases_read_as_the_database_writes_them() {
        assert_eq!(go_release("go1.26.10").as_deref(), Some("1.26.10"));
        assert_eq!(go_release("go1.26").as_deref(), Some("1.26.0"));
        assert_eq!(go_release("go1.26rc1").as_deref(), Some("1.26.0-rc.1"));
        assert_eq!(
            go_release("go1.26.10 X:boringcrypto").as_deref(),
            Some("1.26.10")
        );
        assert_eq!(go_release("1.26"), None);
    }

    #[test]
    fn a_range_affects_from_its_introduction_to_its_fix() {
        let events = vec![
            Event::Introduced("0".into()),
            Event::Fixed("1.25.9".into()),
            Event::Introduced("1.26.0-0".into()),
            Event::Fixed("1.26.11".into()),
        ];
        assert_eq!(affects(&events, "1.25.8"), Some(Some("1.25.9".into())));
        assert_eq!(affects(&events, "1.25.9"), None, "fixed");
        assert_eq!(
            affects(&events, "1.25.20"),
            None,
            "past the fix, before the next introduction"
        );
        assert_eq!(
            affects(&events, "1.26.0-rc.1"),
            Some(Some("1.26.11".into())),
            "a prerelease of the next line"
        );
        assert_eq!(affects(&events, "1.26.10"), Some(Some("1.26.11".into())));
        assert_eq!(affects(&events, "1.26.11"), None);
        let open = vec![Event::Introduced("1.2.0".into())];
        assert_eq!(affects(&open, "9.9.9"), Some(None), "no fix yet");
        let last = vec![
            Event::Introduced("0".into()),
            Event::LastAffected("1.4.0".into()),
        ];
        assert_eq!(affects(&last, "1.4.0"), Some(None));
        assert_eq!(affects(&last, "1.4.1"), None);
    }

    #[test]
    fn a_component_s_modules_its_main_module_and_its_standard_library_are_judged() {
        let record = |id: &str, package: &str, fixed: &str| {
            advisory_from(&format!(
                r#"{{"id":"{id}","aliases":["CVE-1"],"summary":"s","affected":[{{"package":{{"name":"{package}","ecosystem":"Go"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
            ))
            .unwrap()
        };
        let advisories = vec![
            record("GO-1", "golang.org/x/net", "0.48.0"),
            record("GO-2", "stdlib", "1.26.11"),
            record("GO-3", "k8s.io/kubernetes", "1.37.2"),
            record("GO-4", "golang.org/x/net", "0.40.0"),
            record("GO-5", "github.com/fork/yaml", "1.0.0"),
        ];
        let inventory = Inventory {
            components: vec![Component {
                program: "kube-apiserver".into(),
                pids: vec![1],
                version: Some("1.37.1".into()),
                go: Some("go1.26.10".into()),
                main: Some(Module {
                    path: "k8s.io/kubernetes".into(),
                    version: "(devel)".into(),
                    replaces: None,
                }),
                modules: vec![
                    Module {
                        path: "golang.org/x/net".into(),
                        version: "v0.47.0".into(),
                        replaces: None,
                    },
                    Module {
                        path: "github.com/fork/yaml".into(),
                        version: "v1.2.3".into(),
                        replaces: Some(("sigs.k8s.io/yaml".into(), "v0.1.0".into())),
                    },
                ],
                ..Default::default()
            }],
        };
        let found: Vec<(String, String, Option<String>)> = judge(&inventory, &advisories)
            .into_iter()
            .map(|f| (f.advisory, f.version, f.fixed))
            .collect();
        assert_eq!(
            found,
            vec![
                ("GO-1".into(), "v0.47.0".into(), Some("0.48.0".into())),
                ("GO-2".into(), "1.26.10".into(), Some("1.26.11".into())),
                ("GO-3".into(), "1.37.1".into(), Some("1.37.2".into())),
            ],
            "GO-4 is fixed already; GO-5 is past its fix"
        );
        let other = advisory_from(
            r#"{"id":"X","affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[]}]}"#,
        );
        assert_eq!(
            other, None,
            "an advisory of another ecosystem is none of Go's"
        );
    }
}
