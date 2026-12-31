//! Pure-std Linux `/proc` parsers (read-only, no root required).

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::model::{CpuCounters, ProcessEntry, Proto, SocketEntry, SystemMetrics, TcpState};

pub fn parse_ipv4_hex(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    // /proc/net/tcp stores IPv4 in host (little-endian on x86_64/arm64) order.
    let addr = Ipv4Addr::from(val.to_le_bytes());
    Some(addr.to_string())
}

pub fn parse_ipv6_hex(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for chunk_idx in 0..4 {
        let start = chunk_idx * 8;
        let word = u32::from_str_radix(&hex[start..start + 8], 16).ok()?;
        let le = word.to_le_bytes();
        bytes[chunk_idx * 4..chunk_idx * 4 + 4].copy_from_slice(&le);
    }
    let addr = Ipv6Addr::from(bytes);
    if let Some(v4) = addr.to_ipv4_mapped() {
        Some(v4.to_string())
    } else {
        Some(addr.to_string())
    }
}

fn parse_addr_port(token: &str, ipv6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ipv6 {
        parse_ipv6_hex(ip_hex)?
    } else {
        parse_ipv4_hex(ip_hex)?
    };
    Some((ip, port))
}

pub fn parse_proc_net(
    content: &str,
    proto: Proto,
    inode_map: &HashMap<u64, (u32, String)>,
) -> Vec<SocketEntry> {
    let ipv6 = matches!(proto, Proto::Tcp6 | Proto::Udp6);
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_addr_port(cols[1], ipv6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_addr_port(cols[2], ipv6) else {
            continue;
        };
        let state = TcpState::from_hex(cols[3]);
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let (pid, process) = match inode_map.get(&inode) {
            Some((p, name)) => (Some(*p), Some(name.clone())),
            None => (None, None),
        };
        entries.push(SocketEntry {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            inode,
            pid,
            process,
        });
    }
    entries
}

pub fn parse_cpu_counters(content: &str) -> Option<CpuCounters> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let total: u64 = vals.iter().sum();
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    Some(CpuCounters { total, idle })
}

pub fn compute_cpu_percent(prev: CpuCounters, curr: CpuCounters) -> f64 {
    let total_delta = curr.total.saturating_sub(prev.total);
    let idle_delta = curr.idle.saturating_sub(prev.idle);
    if total_delta == 0 {
        return 0.0;
    }
    let busy = total_delta.saturating_sub(idle_delta);
    ((busy as f64) / (total_delta as f64)) * 100.0
}

pub fn parse_meminfo(content: &str) -> (u64, u64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let used_kb = total_kb.saturating_sub(avail_kb);
    (used_kb / 1024, total_kb / 1024)
}

pub fn parse_loadavg(content: &str) -> (f64, f64, f64) {
    let mut it = content.split_whitespace();
    let l1 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let l5 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let l15 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    (l1, l5, l15)
}

pub fn parse_uptime(content: &str) -> u64 {
    content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .map(|s| s as u64)
        .unwrap_or(0)
}

pub fn read_cpu_counters() -> Option<CpuCounters> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    parse_cpu_counters(&raw)
}

fn read_hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".to_string())
}

fn count_cpu_cores() -> usize {
    let Ok(raw) = fs::read_to_string("/proc/stat") else {
        return 1;
    };
    let count = raw
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .and_then(|r| r.chars().next())
                .is_some_and(|c| c.is_ascii_digit())
        })
        .count();
    count.max(1)
}

fn scan_processes_and_inodes() -> (Vec<ProcessEntry>, HashMap<u64, (u32, String)>) {
    let mut processes = Vec::new();
    let mut inodes = HashMap::new();

    let Ok(dir) = fs::read_dir("/proc") else {
        return (processes, inodes);
    };

    for entry in dir.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let proc_dir = entry.path();
        let name = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".to_string());
        let exe = fs::read_link(proc_dir.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().to_string());

        if let Ok(fds) = fs::read_dir(proc_dir.join("fd")) {
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let s = target.to_string_lossy();
                    if let Some(inner) =
                        s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                    {
                        if let Ok(inode) = inner.parse::<u64>() {
                            inodes.insert(inode, (pid, name.clone()));
                        }
                    }
                }
            }
        }

        processes.push(ProcessEntry { pid, name, exe });
    }

    processes.sort_by_key(|p| p.pid);
    (processes, inodes)
}

fn read_net_file(
    path: &Path,
    proto: Proto,
    inodes: &HashMap<u64, (u32, String)>,
) -> Vec<SocketEntry> {
    match fs::read_to_string(path) {
        Ok(content) => parse_proc_net(&content, proto, inodes),
        Err(_) => Vec::new(),
    }
}

pub fn collect(cpu_percent: f64) -> (SystemMetrics, Vec<SocketEntry>, Vec<ProcessEntry>) {
    let mem_raw = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let (mem_used_mb, mem_total_mb) = parse_meminfo(&mem_raw);
    let load_raw = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let (load_1m, load_5m, load_15m) = parse_loadavg(&load_raw);
    let up_raw = fs::read_to_string("/proc/uptime").unwrap_or_default();
    let uptime_secs = parse_uptime(&up_raw);
    let cpu_cores = count_cpu_cores();
    let (processes, inodes) = scan_processes_and_inodes();

    let mut sockets = Vec::new();
    sockets.extend(read_net_file(
        Path::new("/proc/net/tcp"),
        Proto::Tcp,
        &inodes,
    ));
    sockets.extend(read_net_file(
        Path::new("/proc/net/tcp6"),
        Proto::Tcp6,
        &inodes,
    ));
    sockets.extend(read_net_file(
        Path::new("/proc/net/udp"),
        Proto::Udp,
        &inodes,
    ));
    sockets.extend(read_net_file(
        Path::new("/proc/net/udp6"),
        Proto::Udp6,
        &inodes,
    ));

    let metrics = SystemMetrics {
        hostname: read_hostname(),
        cpu_percent,
        mem_used_mb,
        mem_total_mb,
        load_1m,
        load_5m,
        load_15m,
        uptime_secs,
        cpu_cores,
        process_count: processes.len(),
    };
    (metrics, sockets, processes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_hex() {
        assert_eq!(parse_ipv4_hex("0100007F").as_deref(), Some("127.0.0.1"));
        assert_eq!(parse_ipv4_hex("00000000").as_deref(), Some("0.0.0.0"));
        assert_eq!(
            parse_ipv6_hex("00000000000000000000000001000000").as_deref(),
            Some("::1")
        );
        assert_eq!(parse_ipv4_hex("INVALID"), None);
    }

    #[test]
    fn parses_proc_net_tcp_fixture() {
        let fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0
   1: 0100007F:1538 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0 100 0
";
        let mut map = HashMap::new();
        map.insert(12345, (412, "sshd".to_string()));
        let sockets = parse_proc_net(fixture, Proto::Tcp, &map);
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].local_ip, "0.0.0.0");
        assert_eq!(sockets[0].local_port, 22);
        assert_eq!(sockets[0].state, TcpState::Listen);
        assert_eq!(sockets[0].pid, Some(412));
        assert_eq!(sockets[0].process.as_deref(), Some("sshd"));
        assert_eq!(sockets[1].local_ip, "127.0.0.1");
        assert_eq!(sockets[1].local_port, 5432);
        assert_eq!(sockets[1].state, TcpState::Established);
    }

    #[test]
    fn parses_cpu_mem_load_uptime() {
        let c1 = parse_cpu_counters("cpu  100 0 50 850 0 0 0 0\n").unwrap();
        let c2 = parse_cpu_counters("cpu  150 0 100 900 0 0 0 0\n").unwrap();
        let pct = compute_cpu_percent(c1, c2);
        assert!((pct - 66.666).abs() < 0.1);

        let mem = "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n";
        assert_eq!(parse_meminfo(mem), (8000, 16000));
        assert_eq!(
            parse_loadavg("1.25 0.90 0.75 1/412 9999"),
            (1.25, 0.90, 0.75)
        );
        assert_eq!(parse_uptime("3612.45 1234.00"), 3612);
    }
}
