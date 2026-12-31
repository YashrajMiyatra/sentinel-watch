//! Defensive local anomaly detection rules for sentinel-watch.

use crate::model::{Alert, ProcessEntry, Severity, SocketEntry, SystemMetrics, TcpState};

const SENSITIVE_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (23, "Telnet"),
    (2375, "Docker API (unencrypted)"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (27017, "MongoDB"),
];

const TEMP_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

pub fn evaluate(
    metrics: &SystemMetrics,
    sockets: &[SocketEntry],
    processes: &[ProcessEntry],
) -> Vec<Alert> {
    let mut alerts = Vec::new();

    // Rule 1: Executables running out of world-writable temp directories.
    // Ignore read-only FUSE AppImage mounts (`/tmp/.mount_*`) to cut desktop false positives.
    for proc in processes {
        if let Some(exe) = &proc.exe {
            let is_appimage = exe.starts_with("/tmp/.mount_");
            if !is_appimage && TEMP_PREFIXES.iter().any(|p| exe.starts_with(p)) {
                alerts.push(Alert {
                    severity: Severity::High,
                    code: "TMP_EXEC",
                    subject: format!("pid {} ({})", proc.pid, proc.name),
                    message: format!("Executing from temp directory: {}", exe),
                });
            }
            if exe.ends_with(" (deleted)") {
                alerts.push(Alert {
                    severity: Severity::High,
                    code: "DELETED_BIN",
                    subject: format!("pid {} ({})", proc.pid, proc.name),
                    message: format!("On-disk executable was deleted: {}", exe),
                });
            }
        }
    }

    // Rule 2: Sensitive services bound on wildcard interfaces (0.0.0.0 / ::).
    let mut syn_count = 0usize;
    for sock in sockets {
        if matches!(sock.state, TcpState::SynSent | TcpState::SynRecv) {
            syn_count += 1;
        }
        if sock.state == TcpState::Listen && sock.is_wildcard_bind() {
            if let Some((_, svc)) = SENSITIVE_PORTS.iter().find(|(p, _)| *p == sock.local_port) {
                let proc_note = sock
                    .process
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                alerts.push(Alert {
                    severity: Severity::Med,
                    code: "EXPOSED_LISTENER",
                    subject: format!("{}:{}{}", sock.local_ip, sock.local_port, proc_note),
                    message: format!(
                        "{svc} exposed on all interfaces — bind to 127.0.0.1 or firewall it"
                    ),
                });
            } else if sock.local_port >= 1024 {
                alerts.push(Alert {
                    severity: Severity::Low,
                    code: "HIGH_PORT_LISTENER",
                    subject: format!(
                        "{}:{}{}",
                        sock.local_ip,
                        sock.local_port,
                        sock.process
                            .as_deref()
                            .map(|n| format!(" ({n})"))
                            .unwrap_or_default()
                    ),
                    message: "Unprivileged high port bound on wildcard interface".to_string(),
                });
            }
        }
    }

    // Rule 3: Elevated local SYN activity.
    if syn_count >= 15 {
        alerts.push(Alert {
            severity: Severity::Med,
            code: "SYN_SPIKE",
            subject: format!("{syn_count} sockets"),
            message: "Elevated SYN_SENT / SYN_RECV count detected".to_string(),
        });
    }

    // Rule 4: Memory & CPU saturation warnings.
    if metrics.mem_percent() >= 90.0 {
        alerts.push(Alert {
            severity: Severity::Med,
            code: "HIGH_MEM",
            subject: format!("{:.1}% RAM", metrics.mem_percent()),
            message: format!(
                "{} / {} MiB memory in use",
                metrics.mem_used_mb, metrics.mem_total_mb
            ),
        });
    }
    if metrics.cpu_cores > 0 && metrics.load_1m > (metrics.cpu_cores as f64) * 2.0 {
        alerts.push(Alert {
            severity: Severity::Med,
            code: "HIGH_LOAD",
            subject: format!("load {:.2}", metrics.load_1m),
            message: format!("1m load exceeds 2x CPU cores ({})", metrics.cpu_cores),
        });
    }

    alerts.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.code.cmp(b.code)));
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;

    fn base_metrics() -> SystemMetrics {
        SystemMetrics {
            hostname: "test-box".to_string(),
            cpu_percent: 12.0,
            mem_used_mb: 2048,
            mem_total_mb: 16384,
            load_1m: 0.4,
            load_5m: 0.3,
            load_15m: 0.2,
            uptime_secs: 600,
            cpu_cores: 4,
            process_count: 50,
        }
    }

    #[test]
    fn flags_tmp_exec_deleted_bin_and_exposed_db() {
        let procs = vec![
            ProcessEntry {
                pid: 4481,
                name: "dropper".to_string(),
                exe: Some("/tmp/.sync_bin".to_string()),
            },
            ProcessEntry {
                pid: 4490,
                name: "old_daemon".to_string(),
                exe: Some("/usr/local/bin/daemon (deleted)".to_string()),
            },
        ];
        let socks = vec![
            SocketEntry {
                proto: Proto::Tcp,
                local_ip: "0.0.0.0".to_string(),
                local_port: 5432,
                remote_ip: "0.0.0.0".to_string(),
                remote_port: 0,
                state: TcpState::Listen,
                inode: 1,
                pid: Some(900),
                process: Some("postgres".to_string()),
            },
            SocketEntry {
                proto: Proto::Tcp,
                local_ip: "127.0.0.1".to_string(),
                local_port: 6379,
                remote_ip: "0.0.0.0".to_string(),
                remote_port: 0,
                state: TcpState::Listen,
                inode: 2,
                pid: Some(901),
                process: Some("redis".to_string()),
            },
        ];

        let alerts = evaluate(&base_metrics(), &socks, &procs);
        assert_eq!(alerts.len(), 3);
        assert_eq!(alerts[0].severity, Severity::High);
        assert_eq!(alerts[0].code, "DELETED_BIN");
        assert_eq!(alerts[1].code, "TMP_EXEC");
        assert_eq!(alerts[2].code, "EXPOSED_LISTENER");
    }

    #[test]
    fn ignores_appimage_fuse_mounts_in_tmp() {
        let procs = vec![ProcessEntry {
            pid: 7001,
            name: "desktop-app".to_string(),
            exe: Some("/tmp/.mount_AppImg123/usr/bin/app".to_string()),
        }];
        let alerts = evaluate(&base_metrics(), &[], &procs);
        assert!(alerts.is_empty());
    }

    #[test]
    fn clean_loopback_system_has_no_alerts() {
        let alerts = evaluate(&base_metrics(), &[], &[]);
        assert!(alerts.is_empty());
    }
}
