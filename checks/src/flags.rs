//! A component's command-line flags, as its process was started.
//!
//! Kubernetes's components take `--name=value`, `--name value`, or a bare `--name` for a boolean. A token after a
//! `--name` with no `=` is its value unless it begins with `-`; a bare `--name` is `true`. The last of a repeated flag is
//! the one that holds, as in the components' own parser.

use std::collections::BTreeMap;

/// The flags a process was started with, by name (without the leading `--`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Flags {
    values: BTreeMap<String, String>,
}

impl Flags {
    /// The flags in `args`, a process's arguments after its program name.
    pub fn parse(args: &[String]) -> Flags {
        let mut values = BTreeMap::new();
        let mut tokens = args.iter().peekable();
        while let Some(token) = tokens.next() {
            let Some(flag) = token.strip_prefix("--") else {
                continue;
            };
            if flag.is_empty() {
                break;
            }
            match flag.split_once('=') {
                Some((name, value)) => {
                    values.insert(name.to_string(), value.to_string());
                }
                None => {
                    let value = match tokens.peek() {
                        Some(next) if !next.starts_with('-') => {
                            tokens.next().cloned().unwrap_or_default()
                        }
                        _ => "true".to_string(),
                    };
                    values.insert(flag.to_string(), value);
                }
            }
        }
        Flags { values }
    }

    /// The value of `--name`, if it was given.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Whether `--name` was given at all.
    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    /// The flags as `--name=value` arguments, in name order.
    pub fn render(&self) -> Vec<String> {
        self.values
            .iter()
            .map(|(name, value)| format!("--{name}={value}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn each_form_of_a_flag_is_read() {
        let flags = Flags::parse(&args(&[
            "--advertise-address=10.0.2.100",
            "--leader-elect",
            "false",
            "--profiling",
            "--v=2",
            "--bind-address",
            "127.0.0.1",
        ]));
        assert_eq!(flags.get("advertise-address"), Some("10.0.2.100"));
        assert_eq!(flags.get("leader-elect"), Some("false"));
        assert_eq!(flags.get("profiling"), Some("true"));
        assert_eq!(flags.get("bind-address"), Some("127.0.0.1"));
        assert_eq!(flags.get("absent"), None);
    }

    #[test]
    fn the_last_of_a_repeated_flag_holds_and_a_double_dash_ends_the_flags() {
        let flags = Flags::parse(&args(&[
            "--profiling=true",
            "--profiling=false",
            "--",
            "--after=1",
        ]));
        assert_eq!(flags.get("profiling"), Some("false"));
        assert!(!flags.has("after"));
    }

    #[test]
    fn a_value_beginning_with_a_dash_is_a_next_flag_not_a_value() {
        let flags = Flags::parse(&args(&["--anonymous-auth", "--profiling=false"]));
        assert_eq!(flags.get("anonymous-auth"), Some("true"));
        assert_eq!(flags.get("profiling"), Some("false"));
    }
}
