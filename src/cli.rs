use crate::engine::{CheckOptions, SealOptions, run_check, run_seal};
use crate::ir::AseptError;
use crate::output::{render_report, render_seal_report};
use std::io::Write;
use std::path::PathBuf;

enum CommandAction {
    Help,
    Version,
    Check {
        opts: CheckOptions,
        json: bool,
        all: bool,
    },
    Seal(SealOptions),
}

pub fn run_with_io<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    match parse_args(args) {
        Ok(CommandAction::Help) => {
            let _ = write!(stdout, "{USAGE}");
            0
        }
        Ok(CommandAction::Version) => {
            let _ = writeln!(stdout, "asept {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(CommandAction::Check { opts, json, all }) => match run_check(&opts) {
            Ok(report) => {
                if let Err(e) = render_report(&report, json, all, stdout, stderr) {
                    let _ = writeln!(stderr, "asept: io error: {e}");
                    return 2;
                }
                let has_blocking = report
                    .repos
                    .iter()
                    .any(|r| r.findings.iter().any(|f| f.status.is_blocking()));
                if has_blocking { 1 } else { 0 }
            }
            Err(e) => {
                let _ = writeln!(stderr, "asept: {e}");
                2
            }
        },
        Ok(CommandAction::Seal(opts)) => match run_seal(&opts) {
            Ok(report) => {
                if let Err(e) = render_seal_report(&report, stdout, stderr) {
                    let _ = writeln!(stderr, "asept: io error: {e}");
                    return 2;
                }
                0
            }
            Err(e) => {
                let _ = writeln!(stderr, "asept: {e}");
                2
            }
        },
        Err(e) => {
            let _ = writeln!(stderr, "asept: {e}");
            2
        }
    }
}

fn parse_args(args: &[String]) -> Result<CommandAction, AseptError> {
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    if rest.is_empty() {
        return Err(AseptError::Cli(
            "missing subcommand (expected 'check' or 'seal'; run `asept --help`)".to_string(),
        ));
    }

    match rest[0].as_str() {
        "-h" | "--help" => Ok(CommandAction::Help),
        "-V" | "--version" => Ok(CommandAction::Version),
        "check" => parse_check_args(&rest[1..]),
        "seal" => parse_seal_args(&rest[1..]),
        other => Err(AseptError::Cli(format!(
            "unknown subcommand '{other}' (expected 'check' or 'seal')"
        ))),
    }
}

enum ParsedArgs {
    Immediate(CommandAction),
    Target(PathBuf),
}

fn parse_subcommand_args(
    args: &[String],
    mut handle_flag: impl FnMut(&str) -> bool,
) -> Result<ParsedArgs, AseptError> {
    let mut target: Option<PathBuf> = None;
    let mut end_of_flags = false;
    for arg in args {
        if !end_of_flags {
            match arg.as_str() {
                "--" => {
                    end_of_flags = true;
                    continue;
                }
                "-h" | "--help" => return Ok(ParsedArgs::Immediate(CommandAction::Help)),
                "-V" | "--version" => return Ok(ParsedArgs::Immediate(CommandAction::Version)),
                flag if handle_flag(flag) => continue,
                flag if flag.starts_with('-') => {
                    return Err(AseptError::Cli(format!("unknown flag '{flag}'")));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(AseptError::Cli(format!(
                "unexpected extra argument '{arg}'"
            )));
        }
        target = Some(PathBuf::from(arg));
    }
    Ok(ParsedArgs::Target(
        target.unwrap_or_else(|| PathBuf::from(".")),
    ))
}

fn parse_check_args(args: &[String]) -> Result<CommandAction, AseptError> {
    let (mut staged, mut fleet, mut json, mut offline, mut all) =
        (false, false, false, false, false);
    let target = match parse_subcommand_args(args, |flag| {
        match flag {
            "--staged" => staged = true,
            "--fleet" => fleet = true,
            "--json" => json = true,
            "--offline" => offline = true,
            "--all" => all = true,
            _ => return false,
        }
        true
    })? {
        ParsedArgs::Immediate(action) => return Ok(action),
        ParsedArgs::Target(path) => path,
    };

    if staged && fleet {
        return Err(AseptError::Cli(
            "--staged and --fleet cannot be combined".to_string(),
        ));
    }

    Ok(CommandAction::Check {
        opts: CheckOptions {
            target,
            staged,
            fleet,
            offline,
        },
        json,
        all,
    })
}

fn parse_seal_args(args: &[String]) -> Result<CommandAction, AseptError> {
    let mut local = false;
    let target = match parse_subcommand_args(args, |flag| {
        let matched = flag == "--local";
        local |= matched;
        matched
    })? {
        ParsedArgs::Immediate(action) => return Ok(action),
        ParsedArgs::Target(path) => path,
    };

    Ok(CommandAction::Seal(SealOptions { target, local }))
}

const USAGE: &str = "\
asept - multi-ecosystem dependency and supply-chain control plane

USAGE:
  asept check [PATH] [--staged] [--fleet] [--json] [--offline] [--all]
  asept seal [PATH] [--local]
  asept --help | -h
  asept --version | -V

EXIT CODES:
  0  No blocking findings (or seal succeeded)
  1  One or more blocking findings or expired waivers
  2  CLI, config, Git, I/O, or uncached offline error
";
