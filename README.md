# sentinel-watch

> *"control is an illusion."*

A **zero-dependency, read-only Linux network, port & process anomaly monitor** written in pure **Rust** (`std` only).

Reads directly from `/proc` — no root privileges, no `libpcap`, no packet injection, and no external crates — to display live CPU/RAM gauges, listening sockets mapped back to PIDs, active TCP connections, and rule-based local security alerts in a crisp terminal dashboard or structured JSON.

![CI](https://github.com/YashrajMiyatra/sentinel-watch/actions/workflows/ci.yml/badge.svg)
![Rust](https://img.shields.io/badge/rust-std%20only-00ff5f?style=flat-square&logo=rust&logoColor=white)
![Dependencies](https://img.shields.io/badge/crates-zero-00ff5f?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## Screenshot

*Rendered with synthetic RFC 5737 demo data so no real host information is exposed.*

![sentinel-watch dashboard](assets/screenshot.png)

---

## Features

- **Pure Rust `std` (zero external crates)** — compiles cleanly in ~1 second with LTO release stripping.
- **Direct Linux `/proc` inspection** (read-only, no root required):
  - `/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime` — live CPU delta, RAM, load average, core count & uptime.
  - `/proc/net/{tcp,tcp6,udp,udp6}` — hex IPv4/IPv6 + port + TCP state decoding.
  - `/proc/<pid>/{comm,exe,fd/*}` — maps socket inodes back to owning PID & process name (best-effort without root).
- **Local Defensive Rule Engine:**
  - `[HIGH] TMP_EXEC` — processes executing from `/tmp/`, `/var/tmp/`, or `/dev/shm/` *(ignores legitimate `/tmp/.mount_*` AppImage FUSE mounts)*.
  - `[HIGH] DELETED_BIN` — running processes whose on-disk executable was deleted.
  - `[MED]  EXPOSED_LISTENER` — sensitive services (`22`, `23`, `2375`, `3306`, `5432`, `6379`, `9200`, `27017`) bound on `0.0.0.0` / `::`.
  - `[MED]  SYN_SPIKE` — elevated local `SYN_SENT` / `SYN_RECV` socket count (`>= 15`).
  - `[MED]  HIGH_MEM` / `HIGH_LOAD` — RAM `>= 90%` or 1m load `> 2×` CPU cores.
  - `[LOW]  HIGH_PORT_LISTENER` — unprivileged high port (`>= 1024`) bound on a wildcard interface.
- **Good CLI Citizenship:**
  - `--once` (default), `--watch` (`-w`), `--interval SEC` (`-i`), `--json`, `--no-color`
  - Honors `NO_COLOR`, `TERM=dumb`, and automatic TTY detection.

---

## Quick Start

Requires **Linux** and **Rust 1.70+** (uses `std::io::IsTerminal`).

```bash
git clone https://github.com/YashrajMiyatra/sentinel-watch.git
cd sentinel-watch

# Run a single snapshot
cargo run -- --once

# Live refreshing dashboard (every 2 seconds)
cargo run -- --watch --interval 2

# Export structured JSON (for scripting / SIEM pipelines)
cargo run -- --json
```

Build an optimized standalone binary:

```bash
cargo build --release
./target/release/sentinel-watch --watch
```

---

## Project Structure

```text
sentinel-watch/
├── .github/workflows/ci.yml   # rustfmt, clippy (-D warnings), test & release build
├── assets/
│   └── screenshot.png         # Dashboard preview (synthetic RFC 5737 data)
├── src/
│   ├── lib.rs                 # Library root
│   ├── main.rs                # CLI argument parsing & watch loop
│   ├── model.rs               # Domain types & dependency-free JSON serializer
│   ├── procfs.rs              # Pure-std Linux /proc parsers + unit tests
│   ├── rules.rs               # Local anomaly detection rules + unit tests
│   └── ui.rs                  # ANSI dashboard renderer (NO_COLOR & TTY aware)
├── tests/
│   └── cli.rs                 # Binary integration tests (--version, --once, --json)
├── Cargo.toml
└── LICENSE                    # MIT License
```

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## Safety & Educational Disclaimer

`sentinel-watch` is strictly **read-only, local, and defensive**. It never injects packets, scans remote hosts, modifies system state, or requires elevated privileges.

## License

[MIT](LICENSE)
