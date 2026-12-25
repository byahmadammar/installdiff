use clap::Parser;
use installdiff::cli::{Cli, execute};

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    execute(cli)
}
