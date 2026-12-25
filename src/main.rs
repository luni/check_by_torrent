use std::process::ExitCode;

use clap::Parser;

use torsum::cli::Cli;
use torsum::progress::{BarReporter, PlainReporter, Reporter};
use torsum::verify;

fn main() -> ExitCode {
    let cli = Cli::parse();
    run(cli)
}

fn run(cli: Cli) -> ExitCode {
    let cli = cli.into_options();

    if !cli.torrent_file.exists() {
        eprintln!(
            "Error: Torrent file '{}' not found",
            cli.torrent_file.display()
        );
        return ExitCode::from(1);
    }
    if cli.options.delete_orphans && !cli.options.list_orphans {
        eprintln!("Warning: --delete-orphans implies --list-orphans");
    }

    let orphan_mode = cli.options.list_orphans || cli.options.delete_orphans;

    let ctx = match verify::prepare(&cli.torrent_file, cli.path.as_deref()) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            return ExitCode::from(1);
        }
    };

    let mut reporter: Box<dyn Reporter> = if orphan_mode || cli.no_progress {
        Box::new(PlainReporter::new())
    } else {
        // Byte-slicing a multi-byte UTF-8 name mid-character would
        // panic, so truncate by chars instead.
        let truncated: String = ctx.meta.name.chars().take(30).collect();
        let desc = format!("Verifying {truncated}");
        Box::new(BarReporter::new(ctx.meta.display_length, &desc))
    };

    match verify::verify_prepared(&ctx, &cli.options, reporter.as_mut()) {
        Ok(report) if report.success => {
            if !orphan_mode {
                println!("Verification successful");
            }
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("Verification failed");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            ExitCode::from(1)
        }
    }
}
