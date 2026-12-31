//! Command-line entry point for sentinel-watch.

use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use sentinel_watch::model::Snapshot;
use sentinel_watch::procfs;
use sentinel_watch::rules;
use sentinel_watch::ui::{supports_color, Dashboard, VERSION};

struct Config {
    watch: bool,
    interval_ms: u64,
    json: bool,
    color: bool,
}

fn print_help() {
    println!(
        "\
sentinel-watch v{VERSION}
Zero-dependency local Linux network, port & process anomaly monitor.

USAGE:
    sentinel-watch [OPTIONS]

OPTIONS:
    --once               Capture a single snapshot and exit (default)
    -w, --watch          Live refreshing dashboard loop
    -i, --interval SEC   Refresh interval in seconds for --watch (default: 2)
    --json               Emit structured JSON output (implies --once)
    --no-color           Disable ANSI colors
    -h, --help           Show this help message
    -v, --version        Print version information"
    );
}

fn parse_args(args: &[String]) -> Result<Option<Config>, String> {
    let mut cfg = Config {
        watch: false,
        interval_ms: 2000,
        json: false,
        color: supports_color(),
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-v" | "--version" => {
                println!("sentinel-watch {VERSION}");
                return Ok(None);
            }
            "--once" => cfg.watch = false,
            "-w" | "--watch" => cfg.watch = true,
            "--json" => {
                cfg.json = true;
                cfg.watch = false;
            }
            "--no-color" => cfg.color = false,
            "-i" | "--interval" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("Missing value for --interval".to_string());
                };
                let secs: f64 = val
                    .parse()
                    .map_err(|_| format!("Invalid --interval value: {val}"))?;
                if secs < 0.2 || secs > 3600.0 {
                    return Err("--interval must be between 0.2 and 3600 seconds".to_string());
                }
                cfg.interval_ms = (secs * 1000.0) as u64;
            }
            other => return Err(format!("Unknown argument: {other} (try --help)")),
        }
        i += 1;
    }

    Ok(Some(cfg))
}

fn take_snapshot(cpu_percent: f64) -> Snapshot {
    let (metrics, sockets, processes) = procfs::collect(cpu_percent);
    let alerts = rules::evaluate(&metrics, &sockets, &processes);
    Snapshot {
        metrics,
        sockets,
        processes,
        alerts,
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cfg = match parse_args(&raw_args) {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let dash = Dashboard::new(cfg.color);

    if !cfg.watch {
        let prev = procfs::read_cpu_counters();
        thread::sleep(Duration::from_millis(200));
        let curr = procfs::read_cpu_counters();
        let cpu = match (prev, curr) {
            (Some(p), Some(c)) => procfs::compute_cpu_percent(p, c),
            _ => 0.0,
        };
        let snap = take_snapshot(cpu);
        if cfg.json {
            println!("{}", snap.to_json());
        } else {
            print!("{}", dash.render(&snap, false));
        }
        return ExitCode::SUCCESS;
    }

    let mut prev_cpu = procfs::read_cpu_counters();
    loop {
        thread::sleep(Duration::from_millis(cfg.interval_ms));
        let curr_cpu = procfs::read_cpu_counters();
        let cpu = match (prev_cpu, curr_cpu) {
            (Some(p), Some(c)) => procfs::compute_cpu_percent(p, c),
            _ => 0.0,
        };
        prev_cpu = curr_cpu;

        let snap = take_snapshot(cpu);
        print!("{}", dash.render(&snap, true));
    }
}
