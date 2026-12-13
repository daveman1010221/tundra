//! The API server's audit events made fit to leave the node: an exec's or attach's command that looks like it carries a
//! secret is blanked, and the event says so. Kubernetes records a request's URL at every level, and an exec's command
//! is in its URL (`…/exec?command=mysql&command=-pHUNTER2`), so a password typed there would otherwise travel with
//! the record.
//!
//! The maintainer, 2026-12-13: a basic heuristic, not a reading of every script for every use of "pw"; but "password"
//! in an exec is not to be logged. Nothing is ever dropped: an event that is dropped for looking secret is a way to
//! act unrecorded (say "password" in every command), so the event is kept whole but for the command's arguments, and
//! marked. Whoever tries that leaves a trail of marks under their own name instead.

use serde_json::Value;

/// The annotation a redacted event carries, saying what was blanked and why.
pub const REDACTED: &str = "tundra.io/redacted";

/// What a blanked argument becomes.
pub const BLANK: &str = "REDACTED";

/// Whether a command, its arguments joined, looks like it carries a secret: a password, a token, an API key, a key or
/// certificate in PEM, a URL with a password in it, or an Authorization header.
pub fn looks_secret(command: &str) -> bool {
    let c = command.to_ascii_lowercase();
    let words = [
        "password",
        "passwd",
        "pwd=",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "-----begin",
        "authorization:",
        "bearer ",
    ];
    words.iter().any(|w| c.contains(w)) || url_with_password(&c)
}

/// Whether text holds a URL with a password in it (`scheme://user:password@host`).
fn url_with_password(text: &str) -> bool {
    text.split("://").skip(1).any(|rest| {
        let authority = rest.split(['/', ' ', '?', '#']).next().unwrap_or("");
        authority
            .split_once('@')
            .is_some_and(|(userinfo, _)| userinfo.contains(':'))
    })
}

/// The event, made fit to leave the node: when it is an exec or attach whose command looks secret, every argument after
/// the program is blanked in its URL, and the event is marked. Returns whether it changed anything. Nothing else of the
/// event is touched: who, when, which pod, the verb and the result stay.
pub fn redact(event: &mut Value) -> bool {
    let subresource = event["objectRef"]["subresource"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if !matches!(subresource.as_str(), "exec" | "attach") {
        return false;
    }
    let Some(uri) = event["requestURI"].as_str().map(str::to_string) else {
        return false;
    };
    let Some((path, query)) = uri.split_once('?') else {
        return false;
    };
    let params: Vec<&str> = query.split('&').collect();
    let command: Vec<String> = params
        .iter()
        .filter_map(|p| p.strip_prefix("command="))
        .map(decode)
        .collect();
    if !looks_secret(&command.join(" ")) {
        return false;
    }
    let mut seen = 0;
    let blanked: Vec<String> = params
        .iter()
        .map(|p| match p.strip_prefix("command=") {
            Some(value) => {
                seen += 1;
                // The program stays: what was run is part of the record; its arguments are where a secret is.
                if seen == 1 {
                    format!("command={value}")
                } else {
                    format!("command={BLANK}")
                }
            }
            None => p.to_string(),
        })
        .collect();
    event["requestURI"] = Value::String(format!("{path}?{}", blanked.join("&")));
    if !event["annotations"].is_object() {
        event["annotations"] = Value::Object(Default::default());
    }
    event["annotations"][REDACTED] = Value::String(format!(
        "{subresource} command: {} argument(s) after the program blanked, as looking like a secret",
        command.len().saturating_sub(1)
    ));
    true
}

/// A URL query value, percent-decoded (`+` is a space); a malformed escape is kept as it is.
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // Two hex digits after it: a byte. Anything else stays as written.
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(command: &[&str]) -> Value {
        let query: Vec<String> = command
            .iter()
            .map(|c| {
                format!(
                    "command={}",
                    c.replace('%', "%25")
                        .replace(' ', "%20")
                        .replace('-', "%2D")
                )
            })
            .chain(["container=db".to_string(), "stdout=true".to_string()])
            .collect();
        serde_json::json!({
            "kind": "Event", "stage": "ResponseStarted", "verb": "create",
            "requestReceivedTimestamp": "2026-12-13T05:00:00.000000Z",
            "user": {"username": "mallory", "groups": ["system:authenticated"]},
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "app", "name": "db-0"},
            "requestURI": format!("/api/v1/namespaces/app/pods/db-0/exec?{}", query.join("&")),
            "responseStatus": {"code": 101},
        })
    }

    #[test]
    fn a_password_in_an_exec_is_blanked_and_marked_and_the_event_kept() {
        let mut event = exec(&[
            "mysql",
            "-u",
            "root",
            "--password=hunter2",
            "-e",
            "select 1",
        ]);
        let before = event.clone();
        assert!(redact(&mut event));
        let uri = event["requestURI"].as_str().unwrap();
        assert!(
            !uri.contains("hunter2") && !uri.to_lowercase().contains("password"),
            "{uri}"
        );
        assert!(
            uri.contains("command=mysql&") && uri.contains("container=db"),
            "the program and the rest stay: {uri}"
        );
        assert_eq!(uri.matches(&format!("command={BLANK}")).count(), 5);
        assert!(
            event["annotations"][REDACTED]
                .as_str()
                .unwrap()
                .contains("5 argument(s)")
        );
        for keep in [
            "user",
            "verb",
            "objectRef",
            "requestReceivedTimestamp",
            "responseStatus",
            "stage",
        ] {
            assert_eq!(event[keep], before[keep], "{keep} is kept");
        }
    }

    #[test]
    fn whoever_says_password_in_every_command_stays_in_the_record() {
        let mut events: Vec<Value> = (0..20)
            .map(|i| exec(&["sh", "-c", &format!("rm -rf /data/{i} # password")]))
            .collect();
        let marked = events
            .iter_mut()
            .map(redact)
            .filter(|changed| *changed)
            .count();
        assert_eq!(events.len(), 20, "nothing is dropped");
        assert_eq!(marked, 20, "each is marked: the trick leaves a trail");
        assert!(
            events
                .iter()
                .all(|e| e["user"]["username"] == "mallory" && e["objectRef"]["name"] == "db-0")
        );
    }

    #[test]
    fn what_looks_secret_and_what_does_not() {
        for secret in [
            "psql postgres://app:s3cret@db/app",
            "curl -H Authorization: Bearer eyJhbGciOi",
            "echo -----BEGIN PRIVATE KEY-----",
            "vault login token=abc",
            "export API_KEY=1234",
            "PGPASSWORD=x psql",
        ] {
            assert!(looks_secret(secret), "{secret}");
        }
        for plain in [
            "ls -la /var/lib",
            "cat /etc/hosts",
            "curl https://example.com/path",
            "ps aux",
            "pwd",
        ] {
            assert!(!looks_secret(plain), "{plain}");
        }
        let mut quiet = exec(&["ls", "-la"]);
        let before = quiet.clone();
        assert!(!redact(&mut quiet));
        assert_eq!(
            quiet, before,
            "an exec that looks plain is untouched, and unmarked"
        );
    }

    #[test]
    fn only_exec_and_attach_are_judged_and_escapes_are_read() {
        let mut token = serde_json::json!({
            "objectRef": {"resource": "serviceaccounts", "subresource": "token", "namespace": "app", "name": "web"},
            "requestURI": "/api/v1/namespaces/app/serviceaccounts/web/token?command=password",
        });
        assert!(
            !redact(&mut token),
            "a token request's URL is a path, not a command"
        );
        let mut escaped = exec(&["mysql"]);
        escaped["requestURI"] =
            "/api/v1/namespaces/app/pods/db-0/exec?command=mysql&command=%2D%2Dpassword%3Dx".into();
        assert!(redact(&mut escaped), "--password=x, percent-encoded");
        assert_eq!(decode("a%20b+c%zz"), "a b c%zz");
    }
}
