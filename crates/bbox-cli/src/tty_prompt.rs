// SPDX-License-Identifier: Apache-2.0
//! Best-effort interactive terminal approval prompt `[A]llow Once / [S]ession Allow / [D]eny / [R]ewind`.
//!
//! Runs in a background thread while `bbox wrap` is active and opens the controlling
//! terminal directly (`/dev/tty` on Unix, `CONIN$` for input and `CONOUT$` for output on
//! Windows) so it never competes with the wrapped child's stdin/stdout. If no terminal is
//! available (CI, tests, redirected output) the thread simply exits and approvals stay
//! available through the Web Inspector API or `bbox approve`.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use bbox_core::Ledger;
use bbox_snapshot::SnapshotEngine;

struct Tty {
    input: std::fs::File,
    output: Box<dyn Write>,
}

#[cfg(unix)]
fn open_tty() -> Option<Tty> {
    use std::fs::OpenOptions;
    let input = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    let output = input.try_clone().ok()?;
    Some(Tty {
        input,
        output: Box::new(output),
    })
}

#[cfg(windows)]
fn open_tty() -> Option<Tty> {
    use std::fs::OpenOptions;
    // Windows console input and output are separate devices: prompts must go to CONOUT$
    // while answers are read from CONIN$.
    let input = OpenOptions::new().read(true).open("CONIN$").ok()?;
    let output = OpenOptions::new().write(true).open("CONOUT$").ok()?;
    Some(Tty {
        input,
        output: Box::new(output),
    })
}

#[cfg(not(any(unix, windows)))]
fn open_tty() -> Option<Tty> {
    None
}

pub fn spawn_tty_prompt(
    ledger: Arc<Ledger>,
    session_id: String,
    snapshot: Option<Arc<SnapshotEngine>>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let tty = match open_tty() {
            Some(tty) => tty,
            None => return,
        };
        let mut reader = BufReader::new(tty.input);
        let mut out = tty.output;
        let mut prompted: HashSet<String> = HashSet::new();
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let pending = ledger
                .list_approvals(Some(&session_id), Some("pending"))
                .unwrap_or_default();
            for approval in pending {
                if !prompted.insert(approval.id.clone()) {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "\n[BLACKBOX] APPROVAL REQUIRED {}\n  tool  : {}\n  rule  : {}\n  reason: {}\n  args  : {}\n  Choose [A]llow Once / [S]ession Allow / [D]eny / [R]ewind: ",
                    approval.id,
                    approval.tool_name,
                    approval.rule_name.as_deref().unwrap_or("-"),
                    approval.risk_reason,
                    approval.summary,
                );
                let _ = out.flush();
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    return;
                }
                let answer = line.trim().to_ascii_lowercase();
                match answer.as_str() {
                    "a" | "allow" | "allow once" => {
                        match ledger.decide_approval(&approval.id, "allow_once", "tty", false) {
                            Ok(_) => {
                                let _ = writeln!(out, "→ allowed once (logged in the audit chain)");
                            }
                            Err(e) => {
                                let _ = writeln!(out, "→ decision failed: {e}");
                            }
                        }
                    }
                    "s" | "session" | "allow session" => {
                        match ledger.decide_approval(&approval.id, "allow_session", "tty", false) {
                            Ok(_) => {
                                let _ = writeln!(out, "→ allowed for the rest of the session");
                            }
                            Err(e) => {
                                let _ = writeln!(out, "→ decision failed: {e}");
                            }
                        }
                    }
                    "d" | "deny" => {
                        match ledger.decide_approval(&approval.id, "deny", "tty", false) {
                            Ok(_) => {
                                let _ = writeln!(out, "→ denied");
                            }
                            Err(e) => {
                                let _ = writeln!(out, "→ decision failed: {e}");
                            }
                        }
                    }
                    "r" | "rewind" => {
                        let _ = ledger.decide_approval(&approval.id, "deny", "tty", false);
                        if let Some(engine) = &snapshot {
                            match engine.rewind(None, false) {
                                Ok(report) => {
                                    let _ = writeln!(
                                        out,
                                        "→ denied and rewound: {} restored, {} recreated, {} trashed in {} ms (trash: {})",
                                        report.restored,
                                        report.recreated,
                                        report.trashed,
                                        report.duration_ms,
                                        engine.rewound_dir().display()
                                    );
                                }
                                Err(e) => {
                                    let _ = writeln!(out, "→ rewind failed: {e}");
                                }
                            }
                        } else {
                            let _ =
                                writeln!(out, "→ denied (snapshots disabled, nothing to rewind)");
                        }
                    }
                    _ => {
                        let _ = writeln!(out, "→ left pending");
                        prompted.remove(&approval.id);
                    }
                }
                let _ = out.flush();
            }
        }
    })
}
