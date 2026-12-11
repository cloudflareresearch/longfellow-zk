// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Command-line tools for creating, inspecting, and verifying
//! `org.example.mole.cred` credentials.

mod args;
mod claims;
mod client_init;
mod inspect;
mod io_helpers;
mod issue;
mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}

fn run(args: &[String]) -> i32 {
    let Some((subcommand, rest)) = args.split_first() else {
        print_usage();
        return 2;
    };
    match subcommand.as_str() {
        "client-init" => client_init::run(rest),
        "claims" => claims::run(rest),
        "issue" => issue::run(rest),
        "inspect" => inspect::run(rest),
        "verify" => verify::run(rest),
        "-h" | "-help" | "--help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("credential-tool: unknown subcommand {other:?}\n");
            print_usage();
            2
        }
    }
}

fn print_usage() {
    eprint!(
        "credential-tool: org.example.mole.cred issuance and verification tooling\n\
\n\
Usage:\n\
  credential-tool client-init [flags]\n\
  credential-tool claims      [flags]\n\
  credential-tool issue       [flags]\n\
  credential-tool inspect     [flags]\n\
  credential-tool verify      [flags]\n\
\n\
Run \"credential-tool <subcommand> -h\" for flags specific to a subcommand.\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serializes tests that write process output.
    static IO_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn no_args_exits_nonzero() {
        let _guard = IO_LOCK.lock().unwrap();
        assert_eq!(run(&[]), 2);
    }

    #[test]
    fn unknown_subcommand_exits_nonzero() {
        let _guard = IO_LOCK.lock().unwrap();
        assert_eq!(run(&["not-a-real-subcommand".to_string()]), 2);
    }

    #[test]
    fn help_exits_zero() {
        let _guard = IO_LOCK.lock().unwrap();
        assert_eq!(run(&["--help".to_string()]), 0);
    }
}
