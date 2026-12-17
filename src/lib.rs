#![deny(dead_code, unused)]

mod cli;
mod discover;
mod engine;
mod ir;
mod osv;
mod output;
mod parsers;
mod policy;
mod ratchet;
mod store;

use std::io;
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = cli::run_with_io(&args, &mut stdout, &mut stderr);
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

pub fn active_rule_ids() -> &'static [&'static str] {
    ir::ACTIVE_RULE_IDS
}
