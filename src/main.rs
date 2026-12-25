//! Binary entrypoint for `agentscrub`.

use std::process::ExitCode;

fn main() -> ExitCode {
    agentscrub::cli::run()
}
