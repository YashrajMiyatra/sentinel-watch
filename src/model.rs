//! Data models and dependency-free JSON serialization for sentinel-watch.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Tcp6 => "tcp6",
            Proto::Udp => "udp",
            Proto::Udp6 => "udp6",
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown(u8),
}

impl TcpState {
    pub fn from_hex(code: &str) -> Self {
        match u8::from_str_radix(code, 16).unwrap_or(0) {
            0x01 => TcpState::Established,
            0x02 => TcpState::SynSent,
            0x03 => TcpState::SynRecv,
            0x04 => TcpState::FinWait1,
            0x05 => TcpState::FinWait2,
            0x06 => TcpState::TimeWait,
            0x07 => TcpState::Close,
            0x08 => TcpState::CloseWait,
            0x09 => TcpState::LastAck,
            0x0A => TcpState::Listen,
            0x0B => TcpState::Closing,
            other => TcpState::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TcpState::Established => "ESTABLISHED",
            TcpState::SynSent => "SYN_SENT",
            TcpState::SynRecv => "SYN_RECV",
            TcpState::FinWait1 => "FIN_WAIT1",
            TcpState::FinWait2 => "FIN_WAIT2",
            TcpState::TimeWait => "TIME_WAIT",
            TcpState::Close => "CLOSE",
            TcpState::CloseWait => "CLOSE_WAIT",
            TcpState::LastAck => "LAST_ACK",
            TcpState::Listen => "LISTEN",
            TcpState::Closing => "CLOSING",
            TcpState::Unknown(_) => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub proto: Proto,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: TcpState,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

impl SocketEntry {
    pub fn is_wildcard_bind(&self) -> bool {
        matches!(self.local_ip.as_str(), "0.0.0.0" | "::")
    }

    pub fn is_loopback_bind(&self) -> bool {
        self.local_ip == "127.0.0.1" || self.local_ip.starts_with("127.") || self.local_ip == "::1"
    }

    pub fn scope(&self) -> &'static str {
        if self.is_loopback_bind() {
            "loopback"
        } else if self.is_wildcard_bind() {
            "public/all"
        } else {
            "interface"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuCounters {
    pub total: u64,
    pub idle: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SystemMetrics {
    pub hostname: String,
    pub cpu_percent: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub uptime_secs: u64,
    pub cpu_cores: usize,
    pub process_count: usize,
}

impl SystemMetrics {
    pub fn mem_percent(&self) -> f64 {
        if self.mem_total_mb == 0 {
            0.0
        } else {
            (self.mem_used_mb as f64 / self.mem_total_mb as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Med,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Med => "MED",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub severity: Severity,
    pub code: &'static str,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub metrics: SystemMetrics,
    pub sockets: Vec<SocketEntry>,
    pub processes: Vec<ProcessEntry>,
    pub alerts: Vec<Alert>,
}

impl Snapshot {
    pub fn listening(&self) -> Vec<&SocketEntry> {
        let mut list: Vec<&SocketEntry> = self
            .sockets
            .iter()
            .filter(|s| {
                s.state == TcpState::Listen
                    || (matches!(s.proto, Proto::Udp | Proto::Udp6) && s.remote_port == 0)
            })
            .collect();
        list.sort_by_key(|s| (s.local_port, s.proto.as_str()));
        list
    }

    pub fn established(&self) -> Vec<&SocketEntry> {
        let mut list: Vec<&SocketEntry> = self
            .sockets
            .iter()
            .filter(|s| s.state == TcpState::Established)
            .collect();
        list.sort_by_key(|s| (s.remote_port, s.local_port));
        list
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"hostname\": \"{}\",\n",
            escape_json(&self.metrics.hostname)
        ));
        out.push_str("  \"metrics\": {\n");
        out.push_str(&format!(
            "    \"cpu_percent\": {:.1},\n",
            self.metrics.cpu_percent
        ));
        out.push_str(&format!(
            "    \"mem_used_mb\": {},\n",
            self.metrics.mem_used_mb
        ));
        out.push_str(&format!(
            "    \"mem_total_mb\": {},\n",
            self.metrics.mem_total_mb
        ));
        out.push_str(&format!(
            "    \"mem_percent\": {:.1},\n",
            self.metrics.mem_percent()
        ));
        out.push_str(&format!(
            "    \"load_avg\": [{:.2}, {:.2}, {:.2}],\n",
            self.metrics.load_1m, self.metrics.load_5m, self.metrics.load_15m
        ));
        out.push_str(&format!(
            "    \"uptime_secs\": {},\n",
            self.metrics.uptime_secs
        ));
        out.push_str(&format!("    \"cpu_cores\": {},\n", self.metrics.cpu_cores));
        out.push_str(&format!(
            "    \"process_count\": {}\n",
            self.metrics.process_count
        ));
        out.push_str("  },\n");

        out.push_str("  \"alerts\": [\n");
        for (i, a) in self.alerts.iter().enumerate() {
            let comma = if i + 1 < self.alerts.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"severity\": \"{}\", \"code\": \"{}\", \"subject\": \"{}\", \"message\": \"{}\"}}{}\n",
                a.severity.as_str(),
                escape_json(a.code),
                escape_json(&a.subject),
                escape_json(&a.message),
                comma
            ));
        }
        out.push_str("  ],\n");

        out.push_str("  \"listening\": [\n");
        let listeners = self.listening();
        for (i, s) in listeners.iter().enumerate() {
            let comma = if i + 1 < listeners.len() { "," } else { "" };
            let pid = s
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "null".to_string());
            let proc_name = s
                .process
                .as_deref()
                .map(|p| format!("\"{}\"", escape_json(p)))
                .unwrap_or_else(|| "null".to_string());
            out.push_str(&format!(
                "    {{\"proto\": \"{}\", \"local\": \"{}:{}\", \"scope\": \"{}\", \"pid\": {}, \"process\": {}}}{}\n",
                s.proto.as_str(),
                escape_json(&s.local_ip),
                s.local_port,
                s.scope(),
                pid,
                proc_name,
                comma
            ));
        }
        out.push_str("  ],\n");

        out.push_str(&format!(
            "  \"established_count\": {}\n",
            self.established().len()
        ));
        out.push('}');
        out
    }
}

pub fn escape_json(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => escaped.push_str(&format!("\\u{:04x}", c as u32)),
            c => escaped.push(c),
        }
    }
    escaped
}
