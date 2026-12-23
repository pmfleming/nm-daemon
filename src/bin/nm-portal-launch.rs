//! Opens a claimed portal intent in the user's default browser. No retry policy.
use anyhow::{Context, Result, ensure};
use std::{
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OPENER: &str = "xdg-open";
/// A running browser takes the URL and the opener exits at once. A browser that
/// had to start keeps the opener alive, so surviving this long is a hand-over.
const HANDOVER_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug)]
struct Intent {
    url: String,
    expires_at_ms: u64,
}
impl Intent {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut args = args.into_iter();
        let mut url = None;
        let mut expires = None;
        while let Some(key) = args.next() {
            let value = args.next().context("missing argument value")?;
            match key.as_str() {
                "--url" if url.is_none() => url = Some(value),
                "--expires-at-ms" if expires.is_none() => expires = Some(value.parse::<u64>()?),
                _ => anyhow::bail!("unknown or repeated argument"),
            }
        }
        let url = url.context("missing URL")?;
        ensure!(
            url.len() <= 4096
                && !url
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '\\'),
            "unsafe URL"
        );
        let parsed = url::Url::parse(&url)?;
        ensure!(
            (url.starts_with("http://") || url.starts_with("https://"))
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "expected credential-free HTTP(S) URL"
        );
        Ok(Self {
            url,
            expires_at_ms: expires.context("missing deadline")?,
        })
    }
    fn fresh(&self) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        ensure!(
            now < u128::from(self.expires_at_ms),
            "portal intent expired"
        );
        Ok(())
    }
}

/// The opener command. Under systemd it gets its own scope: a browser started
/// here must outlive the shell service that asked for it.
fn open_command(url: &str, scoped: bool) -> Command {
    let mut command = if scoped {
        let mut command = Command::new("systemd-run");
        command
            .args([
                "--user",
                "--scope",
                "--collect",
                "--quiet",
                "--slice=app.slice",
                "--",
            ])
            .arg(OPENER);
        command
    } else {
        Command::new(OPENER)
    };
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn spawn_opener(url: &str) -> Result<Child> {
    if std::env::var_os("INVOCATION_ID").is_some() {
        match open_command(url, true).spawn() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            spawned => return spawned.context("start browser"),
        }
    }
    open_command(url, false).spawn().context("start browser")
}

fn wait_for_handover(child: &mut Child, wait: Duration) -> std::io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + wait;
    loop {
        let status = child.try_wait()?;
        if status.is_some() || Instant::now() >= deadline {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `failed` promises that nothing opened. An opener killed midway cannot.
fn outcome(status: Option<ExitStatus>) -> &'static str {
    match status {
        None => "opened",
        Some(status) if status.success() => "opened",
        Some(status) if status.code().is_some() => "failed",
        Some(_) => "uncertain",
    }
}

fn launch(intent: &Intent) -> Result<&'static str> {
    intent.fresh()?;
    let mut child = spawn_opener(&intent.url)?;
    Ok(match wait_for_handover(&mut child, HANDOVER_WAIT) {
        Ok(status) => {
            if let Some(status) = status.filter(|status| !status.success()) {
                eprintln!("portal launch: {OPENER} ended with {status}");
            }
            outcome(status)
        }
        Err(error) => {
            eprintln!("portal launch: {error}");
            "uncertain"
        }
    })
}

fn main() {
    let result = Intent::parse(std::env::args().skip(1)).and_then(|intent| launch(&intent));
    let outcome = result.unwrap_or_else(|error| {
        eprintln!("portal launch: {error:#}");
        "failed"
    });
    println!("{}", serde_json::json!({"outcome":outcome}));
}

#[cfg(test)]
mod tests {
    use super::{Command, Duration, Intent, Result, open_command, outcome, wait_for_handover};

    fn parse(url: &str) -> Result<Intent> {
        Intent::parse(["--url", url, "--expires-at-ms", "0"].map(String::from))
    }

    #[test]
    fn only_a_credential_free_http_url_and_deadline_are_accepted() {
        let intent = parse("http://example.org/path?a=b&c=d").unwrap();
        assert!(intent.fresh().is_err());
        for url in [
            "javascript:alert(1)",
            "file:///tmp/a",
            "http://u:p@host",
            "http://a\\b",
            "http://a/\n",
            "--help",
        ] {
            assert!(parse(url).is_err(), "{url}");
        }
        assert!(Intent::parse(["--episode", "fake"].map(String::from)).is_err());
        assert!(Intent::parse(["--url", "http://a/"].map(String::from)).is_err());
    }

    #[test]
    fn the_default_browser_gets_one_literal_url_and_its_own_scope() {
        let url = "http://example.org/?q=$(touch%20/tmp/pwn)&x=1";
        let words = |command: Command| {
            std::iter::once(command.get_program())
                .chain(command.get_args())
                .map(|word| word.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(words(open_command(url, false)), ["xdg-open", url]);
        let scoped = words(open_command(url, true));
        assert_eq!(scoped[0], "systemd-run");
        assert!(scoped.contains(&"--scope".to_owned()));
        assert_eq!(scoped[scoped.len() - 3..], ["--", "xdg-open", url]);
    }

    #[test]
    fn outcomes_follow_what_the_opener_can_prove() {
        let run = |script: &str, wait: u64| {
            let mut child = Command::new("sh").args(["-c", script]).spawn().unwrap();
            let status = wait_for_handover(&mut child, Duration::from_millis(wait)).unwrap();
            if status.is_none() {
                child.kill().unwrap();
                child.wait().unwrap();
            }
            outcome(status)
        };
        assert_eq!(run("exit 0", 5000), "opened");
        assert_eq!(run("exit 3", 5000), "failed");
        assert_eq!(run("kill -KILL $$", 5000), "uncertain");
        assert_eq!(run("exec sleep 30", 100), "opened", "browser still running");
    }
}
