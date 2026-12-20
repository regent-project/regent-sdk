//! The POSIX `sh` script running probes in parallel: one background job per
//! probe, results collected in a temporary directory, then one line per
//! probe: `regent-probe <index> <exit code> <ms or -> <detail>`.

use std::fmt::Write;

use super::{Resolved, whole_seconds};
use crate::hosts::transports::shell_quote;

const PRELUDE: &str = r#"d=$(mktemp -d 2>/dev/null || mktemp -d -t regent-probe) || { echo 'regent-probe: no temporary directory' >&2; exit 3; }
trap 'rm -rf "$d"' EXIT
now() { t=$(date +%s%3N 2>/dev/null) && case $t in ''|*[!0-9]*) ;; *) echo "$t" ;; esac; }
run() {
  s=$(now)
  "probe_$1" >"$d/$1.out" 2>&1
  echo $? >"$d/$1.rc"
  e=$(now)
  if [ -n "$s" ] && [ -n "$e" ]; then echo $((e - s)) >"$d/$1.ms"; fi
}
"#;

pub(super) fn script(probes: &[Resolved]) -> String {
    let mut script = PRELUDE.to_string();
    for (index, probe) in probes.iter().enumerate() {
        let _ = writeln!(script, "probe_{index}() {{\n{}}}", body(index, probe));
    }
    for index in 0..probes.len() {
        let _ = writeln!(script, "run {index} &");
    }
    let indexes: Vec<String> = (0..probes.len()).map(|i| i.to_string()).collect();
    let _ = write!(
        script,
        r#"wait
for i in {}; do
  printf 'regent-probe %s %s %s %s\n' "$i" "$(cat "$d/$i.rc" 2>/dev/null || echo 255)" "$(cat "$d/$i.ms" 2>/dev/null || echo -)" "$(head -c 300 "$d/$i.out" 2>/dev/null | tr '\r\n' '  ')"
done
"#,
        indexes.join(" ")
    );
    script
}

fn body(index: usize, probe: &Resolved) -> String {
    match probe {
        Resolved::Http {
            url,
            connect_to,
            status,
            body,
            ca_file,
            insecure,
            timeout,
        } => {
            let seconds = whole_seconds(*timeout);
            let mut options = String::new();
            if let Some(ca_file) = ca_file {
                let _ = write!(options, " --cacert {}", shell_quote(ca_file));
            }
            if *insecure {
                options.push_str(" -k");
            }
            if let Some(connect_to) = connect_to {
                let _ = write!(options, " --connect-to {}", shell_quote(connect_to));
            }
            let accepted = if status.is_empty() {
                "2??|3??".to_string()
            } else {
                status
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join("|")
            };
            let body_check = match body {
                Some(text) => format!(
                    "  grep -qF -e {} \"$d/{index}.body\" || {{ echo \"status $code, the body lacks the expected text\"; return 1; }}\n",
                    shell_quote(text)
                ),
                None => String::new(),
            };
            format!(
                r#"  command -v curl >/dev/null 2>&1 || {{ echo 'curl is not installed on the host'; return 2; }}
  code=$(curl -sS -o "$d/{index}.body" -w '%{{http_code}}' --max-time {seconds}{options} {url} 2>"$d/{index}.err")
  rc=$?
  if [ "$rc" -eq 28 ]; then echo 'timed out after {seconds}s'; return 1; fi
  if [ "$rc" -ne 0 ]; then sed -n 1p "$d/{index}.err"; return 1; fi
  case "$code" in {accepted}) ;; *) echo "status $code"; return 1 ;; esac
{body_check}  echo "status $code"
"#,
                url = shell_quote(url),
            )
        }
        Resolved::Tcp {
            host,
            port,
            timeout,
        } => {
            let seconds = whole_seconds(*timeout);
            format!(
                r#"  if command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
    timeout {seconds} bash -c 'exec 3<>"/dev/tcp/$1/$2"' regent-probe {host} {port} 2>"$d/{index}.err"
    rc=$?
    if [ "$rc" -eq 0 ]; then echo connected; return 0; fi
    if [ "$rc" -eq 124 ]; then echo 'timed out after {seconds}s'; return 1; fi
    sed -n 1p "$d/{index}.err"; return 1
  elif command -v nc >/dev/null 2>&1; then
    if nc -z -w {seconds} {host} {port} >/dev/null 2>&1; then echo connected; return 0; fi
    echo 'no connection'; return 1
  fi
  echo 'neither bash with timeout nor nc is installed on the host'; return 2
"#,
                host = shell_quote(host),
            )
        }
        Resolved::Command { cmd, timeout } => {
            let seconds = whole_seconds(*timeout);
            format!(
                r#"  if command -v timeout >/dev/null 2>&1; then timeout {seconds} sh -c {cmd} >"$d/{index}.cmd" 2>&1; else sh -c {cmd} >"$d/{index}.cmd" 2>&1; fi
  rc=$?
  if [ "$rc" -eq 124 ]; then echo 'timed out after {seconds}s'; fi
  cat "$d/{index}.cmd"
  return "$rc"
"#,
                cmd = shell_quote(cmd),
            )
        }
    }
}
