//! Pure-std ANSI terminal dashboard renderer with NO_COLOR & TTY awareness.

use std::env;
use std::io::{self, IsTerminal};

use crate::model::{Severity, Snapshot, SocketEntry};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const GREEN: &str = "\x1b[38;5;46m";
const RED: &str = "\x1b[38;5;196m";
const AMBER: &str = "\x1b[38;5;214m";
const CYAN: &str = "\x1b[38;5;51m";
const GRAY: &str = "\x1b[38;5;244m";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const BANNER: &str = r#"                 _   _            _                      _       _
  ___  ___ _ __ | |_(_)_ __   ___| |    __      ____ _| |_ ___| |__
 / __|/ _ \ '_ \| __| | '_ \ / _ \ |____\ \ /\ / / _` | __/ __| '_ \
 \__ \  __/ | | | |_| | | | |  __/ |_____\ V  V / (_| | || (__| | | |
 |___/\___|_| |_|\__|_|_| |_|\___|_|      \_/\_/ \__,_|\__\___|_| |_|"#;

pub fn supports_color() -> bool {
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var("TERM").map(|t| t == "dumb").unwrap_or(false) {
        return false;
    }
    io::stdout().is_terminal()
}

pub struct Dashboard {
    color: bool,
}

impl Dashboard {
    pub fn new(color: bool) -> Self {
        Self { color }
    }

    fn style(&self, text: &str, code: &str, bold: bool) -> String {
        if !self.color {
            return text.to_string();
        }
        if bold {
            format!("{BOLD}{code}{text}{RESET}")
        } else {
            format!("{code}{text}{RESET}")
        }
    }

    fn bar(&self, pct: f64, width: usize) -> String {
        let clamped = pct.clamp(0.0, 100.0);
        let filled = ((clamped / 100.0) * width as f64).round() as usize;
        let full = "█".repeat(filled);
        let empty = "░".repeat(width.saturating_sub(filled));
        let color = if clamped >= 90.0 {
            RED
        } else if clamped >= 70.0 {
            AMBER
        } else {
            GREEN
        };
        format!(
            "{}{}",
            self.style(&full, color, false),
            self.style(&empty, GRAY, false)
        )
    }

    fn rule(&self, width: usize) -> String {
        self.style(&"─".repeat(width), GRAY, false)
    }

    pub fn render(&self, snap: &Snapshot, live_mode: bool) -> String {
        let mut out = String::with_capacity(4096);
        let w = 78;

        if live_mode {
            out.push_str("\x1b[H\x1b[2J");
        }

        out.push_str(&self.style(BANNER, GREEN, true));
        out.push('\n');
        out.push_str(&self.rule(w));
        out.push('\n');

        let m = &snap.metrics;
        let uptime = format_uptime(m.uptime_secs);
        out.push_str(&format!(
            "  {} {}  {}  {} {}  {}  {} {}\n",
            self.style("host:", CYAN, true),
            self.style(&m.hostname, GREEN, true),
            self.style("|", GRAY, false),
            self.style("uptime:", CYAN, true),
            uptime,
            self.style("|", GRAY, false),
            self.style("sentinel-watch", GRAY, false),
            self.style(&format!("v{VERSION}"), GRAY, false),
        ));
        out.push_str(&self.rule(w));
        out.push('\n');

        // System gauges
        out.push_str(&format!(
            "  {} {} {:5.1}%   {}  {:.2} {:.2} {:.2} ({} cores)\n",
            self.style("CPU:", CYAN, true),
            self.bar(m.cpu_percent, 18),
            m.cpu_percent,
            self.style("LOAD:", CYAN, true),
            m.load_1m,
            m.load_5m,
            m.load_15m,
            m.cpu_cores,
        ));
        out.push_str(&format!(
            "  {} {} {:5.1}%   {}  {} / {} MiB   {} {}\n",
            self.style("RAM:", CYAN, true),
            self.bar(m.mem_percent(), 18),
            m.mem_percent(),
            self.style("USED:", CYAN, true),
            m.mem_used_mb,
            m.mem_total_mb,
            self.style("PROCS:", CYAN, true),
            m.process_count,
        ));

        // Alerts section
        out.push('\n');
        out.push_str(&format!(
            "  {} ({})\n",
            self.style("SECURITY ALERTS", AMBER, true),
            snap.alerts.len()
        ));
        out.push_str(&self.rule(w));
        out.push('\n');
        if snap.alerts.is_empty() {
            out.push_str(&format!(
                "  {} No local anomalies detected.\n",
                self.style("[OK]", GREEN, true)
            ));
        } else {
            for alert in snap.alerts.iter().take(8) {
                let badge = match alert.severity {
                    Severity::High => self.style("[HIGH]", RED, true),
                    Severity::Med => self.style("[MED] ", AMBER, true),
                    Severity::Low => self.style("[LOW] ", CYAN, false),
                };
                out.push_str(&format!(
                    "  {badge} {} {} — {}\n",
                    self.style(&format!("{:<18}", alert.code), CYAN, false),
                    alert.subject,
                    self.style(&alert.message, GRAY, false),
                ));
            }
            if snap.alerts.len() > 8 {
                out.push_str(&self.style(
                    &format!(
                        "  ... and {} more alerts (use --json for full output)\n",
                        snap.alerts.len() - 8
                    ),
                    GRAY,
                    false,
                ));
            }
        }

        // Listening sockets table
        let listeners = snap.listening();
        out.push('\n');
        out.push_str(&format!(
            "  {} ({})\n",
            self.style("LISTENING SOCKETS", CYAN, true),
            listeners.len()
        ));
        out.push_str(&self.rule(w));
        out.push('\n');
        out.push_str(&self.style(
            &format!(
                "  {:<6} {:<24} {:<11} {:<7} {}\n",
                "PROTO", "LOCAL ADDRESS", "SCOPE", "PID", "PROCESS"
            ),
            CYAN,
            true,
        ));
        for sock in listeners.iter().take(12) {
            out.push_str(&self.format_listener_row(sock));
        }
        if listeners.len() > 12 {
            out.push_str(&self.style(
                &format!("  ... and {} more listeners\n", listeners.len() - 12),
                GRAY,
                false,
            ));
        }

        // Established summary footer
        let est = snap.established();
        out.push('\n');
        out.push_str(&self.rule(w));
        out.push('\n');
        let mode_hint = if live_mode {
            "press Ctrl-C to stop"
        } else {
            "run with --watch for live refresh, or --json for export"
        };
        out.push_str(&format!(
            "  {} {} active TCP connections   {}\n",
            self.style("ESTABLISHED:", CYAN, true),
            self.style(&est.len().to_string(), GREEN, true),
            self.style(mode_hint, GRAY, false),
        ));
        out
    }

    fn format_listener_row(&self, sock: &SocketEntry) -> String {
        let local = format!("{}:{}", sock.local_ip, sock.local_port);
        let local_disp = truncate(&local, 24);
        let scope_plain = format!("{:<11}", sock.scope());
        let scope_styled = if sock.is_loopback_bind() {
            self.style(&scope_plain, GREEN, false)
        } else if sock.is_wildcard_bind() {
            self.style(&scope_plain, AMBER, false)
        } else {
            self.style(&scope_plain, CYAN, false)
        };
        let pid_str = sock
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let proc_str = sock.process.as_deref().unwrap_or("-");
        format!(
            "  {:<6} {:<24} {} {:<7} {}\n",
            sock.proto.as_str(),
            local_disp,
            scope_styled,
            pid_str,
            proc_str
        )
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else {
        format!("{hours:02}h {mins:02}m")
    }
}
