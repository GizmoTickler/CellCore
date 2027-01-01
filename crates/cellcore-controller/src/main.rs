//! Read-only host controller CLI (`V7-09` preview, zero network listeners).

#![forbid(unsafe_code)]

use std::process;

fn usage() -> &'static str {
    "Usage:\n  \
     cellcore-controller schema\n  \
     cellcore-controller check-report <json>"
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [cmd] if cmd == "schema" => {
            print!("{}", cellcore_controller::MIGRATION_001_SQL);
            0
        }
        [cmd, raw] if cmd == "check-report" => {
            match cellcore_controller::validate_sanitized_report_json(raw) {
                Ok(rep) => {
                    println!(
                        "ok=1 epoch={} seq={} incidentCode={} drift={}",
                        rep.epoch, rep.seq, rep.incident_code, rep.drift
                    );
                    0
                }
                Err(e) => {
                    eprintln!("cellcore-controller check-report failed: {e:?}");
                    1
                }
            }
        }
        [flag] if flag == "-h" || flag == "--help" || flag == "help" => {
            println!("{}", usage());
            0
        }
        _ => {
            eprintln!("{}", usage());
            2
        }
    };
    process::exit(code);
}
