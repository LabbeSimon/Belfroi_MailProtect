//! External commands with a timeout, like `subprocess.run(..., capture_output=True, timeout=...)`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::py;
use crate::Error;

#[derive(Debug)]
pub struct Output {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Python's rendering of the command line in error messages: `['prog', 'arg', ...]`.
fn argv_repr(program: &str, args: &[&str]) -> String {
    let items: Vec<String> = std::iter::once(program).chain(args.iter().copied()).map(py::repr).collect();
    format!("[{}]", items.join(", "))
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    })
}

/// Runs `program args...`; `input` is written to stdin (otherwise stdin is inherited).
/// The child is killed once `timeout` is exceeded.
pub fn run(program: &str, args: &[&str], input: Option<Vec<u8>>, timeout: Duration) -> Result<Output, Error> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::inherit() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| py::os_error(&e, program))?;
    let writer = match (input, child.stdin.take()) {
        (Some(data), Some(mut stdin)) => Some(thread::spawn(move || {
            let _ = stdin.write_all(&data);
        })),
        _ => None,
    };
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Command '{}' timed out after {} seconds",
                argv_repr(program, args),
                timeout.as_secs()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    Ok(Output {
        // Like Python's returncode: a child killed by signal N gives -N.
        code: status.code().unwrap_or_else(|| {
            use std::os::unix::process::ExitStatusExt;
            -status.signal().unwrap_or(0)
        }),
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_and_feeds_stdin() {
        let o = run("sh", &["-c", "cat; echo err >&2; exit 3"], Some(b"hello".to_vec()), Duration::from_secs(5)).unwrap();
        assert_eq!((o.code, &o.stdout[..], &o.stderr[..]), (3, &b"hello"[..], &b"err\n"[..]));
    }

    #[test]
    fn timeout_and_missing_program() {
        let e = run("sleep", &["5"], None, Duration::from_millis(100)).unwrap_err();
        assert_eq!(e.to_string(), "Command '['sleep', '5']' timed out after 0 seconds");
        let e = run("/nonexistent/doveadm", &[], None, Duration::from_secs(1)).unwrap_err();
        assert_eq!(e.to_string(), "[Errno 2] No such file or directory: '/nonexistent/doveadm'");
    }
}
