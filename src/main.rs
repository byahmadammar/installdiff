use std::process::ExitCode;

use clap::Parser;
use installdiff::cli::{Cli, execute, format_cli_error, should_use_stderr_color};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprint!("{}", format_cli_error(&err, should_use_stderr_color()));
            ExitCode::FAILURE
        }
    }
}
