#![forbid(unsafe_code)]

//! whois — WHOIS client CLI.

use sigmaos_whois::{parse_fields, whois_opts, WhoisError};
use std::env;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: whois [--server HOST] [-s HOST] [-f FIELD] name\n       whois --server HOST name\n       whois -f FIELD name   (print single field)";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn main() -> ExitCode {
    let mut server: Option<String> = None;
    let mut field: Option<String> = None;
    let mut name: Option<String> = None;
    let mut args = env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => help(),
            "--server" => server = args.next(),
            "-s" => server = args.next(),
            "-f" => field = args.next(),
            "-H" => {}
            _ if a.starts_with("--server=") => server = Some(a[9..].to_string()),
            _ if a.starts_with('-') => {
                eprintln!("whois: unknown option {a}");
                usage();
            }
            _ => name = Some(a),
        }
    }
    let name = match name {
        Some(n) => n,
        None => usage(),
    };
    match whois_opts(&name, server.as_deref(), 5, Duration::from_secs(20)) {
        Ok((srv, text)) => {
            if let Some(f) = field {
                let want = f.to_ascii_lowercase();
                for (k, v) in parse_fields(&text) {
                    if k.to_ascii_lowercase().contains(&want) {
                        println!("{v}");
                        return ExitCode::SUCCESS;
                    }
                }
                eprintln!("whois: field '{f}' not found");
                return ExitCode::FAILURE;
            }
            println!(";; Querying whois server: {srv}");
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(WhoisError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
            eprintln!("whois: connection timed out");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("whois: {e}");
            ExitCode::FAILURE
        }
    }
}
