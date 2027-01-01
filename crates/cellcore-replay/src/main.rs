#![forbid(unsafe_code)]

use std::path::Path;
use std::process;

fn usage() -> &'static str {
    "Usage:\n  \
     cellcore-replay check <fixtures-dir>\n  \
     cellcore-replay score <holdout.json>\n  \
     cellcore-replay diagnose <diagnosis.ndjson>"
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [cmd, path] if cmd == "check" => match cellcore_replay::replay::check_dir(Path::new(path)) {
            Ok(out) => {
                print!("{out}");
                0
            }
            Err(e) => {
                eprintln!("cellcore-replay check failed: {e}");
                1
            }
        },
        [cmd, path] if cmd == "score" => match cellcore_replay::score::score_file(Path::new(path)) {
            Ok(out) => {
                print!("{out}");
                0
            }
            Err(e) => {
                eprintln!("cellcore-replay score failed: {e}");
                1
            }
        },
        [cmd, path] if cmd == "diagnose" => {
            match cellcore_replay::diagnose::diagnose_file(Path::new(path)) {
                Ok(out) => {
                    print!("{out}");
                    0
                }
                Err(e) => {
                    eprintln!("cellcore-replay diagnose failed: {e}");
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
