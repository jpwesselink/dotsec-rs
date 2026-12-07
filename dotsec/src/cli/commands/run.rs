use clap::{arg, Command};
use log::debug;

use crate::cli::helpers::{collect_validation_errors, report_validation_errors, with_progress};
use crate::default_options::DefaultOptions;

pub fn command() -> Command {
    Command::new("run")
        .about("Run a command with decrypted env vars injected from .sec or .env")
        .after_help(
            "Examples:\n  \
             dotsec run -- node server.js          # from .sec (decrypts)\n  \
             dotsec run --env-file .env -- node server.js  # from plain .env\n  \
             dotsec run -- npm start\n  \
             dotsec run -- cargo run\n\n\
             The -- separates dotsec options from your command.",
        )
        .arg(arg!(--"env-file" <FILE> "Use a plain .env file instead of .sec").required(false))
        .arg(arg!(<cmd> ... "Command to run").trailing_var_arg(true))
}

pub async fn match_args(
    matches: &clap::ArgMatches,
    default_options: &DefaultOptions<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(command_matches) = matches.subcommand_matches("run") {
        let cmd_parts: Vec<String> = command_matches
            .get_many::<String>("cmd")
            .unwrap_or_default()
            .cloned()
            .collect();

        if cmd_parts.is_empty() {
            return Err("No command specified. Usage: dotsec run -- <command>".into());
        }

        let env_file = command_matches.get_one::<String>("env-file");

        let lines = if let Some(env_file) = env_file {
            debug!("Loading plain env file: {}", env_file);
            let content = dotsec::load_file(env_file)?;
            dotsec::parse_content(&content)?
        } else {
            let encryption_engine = &default_options.encryption_engine;
            debug!("Decrypting {} for run", default_options.sec_file);
            with_progress(
                "Decrypting...",
                dotsec::decrypt_sec_to_lines(
                    default_options.sec_file,
                    encryption_engine,
                    &default_options.schema_hash,
                ),
            )
            .await?
        };

        // Validate before anything reaches the child: a value that breaks
        // its @type/@pattern/schema rules (e.g. a tampered plaintext URL, which
        // the file MAC deliberately doesn't cover) must never be injected.
        let source = env_file
            .map(String::as_str)
            .unwrap_or(default_options.sec_file);
        let errors = collect_validation_errors(&lines, default_options.schema_path.as_deref())?;
        if report_validation_errors(source, &errors) > 0 {
            return Err(format!(
                "Validation failed — not running `{}`. Fix the values or run `dotsec validate` for details.",
                cmd_parts.join(" ")
            )
            .into());
        }

        let env_vars = dotsec::resolve_env_vars(&lines);
        let secrets =
            dotsec::with_encoded_variants(dotsec::collect_secret_values(&lines, &env_vars));
        debug!(
            "Running: {:?} with {} env vars, {} secrets redacted",
            cmd_parts,
            env_vars.len(),
            secrets.len()
        );

        let status = dotsec::run_command(&cmd_parts, &env_vars, &secrets).await?;
        std::process::exit(status);
    }
    Ok(())
}
