use indicatif::{ProgressBar, ProgressStyle};

/// Sink for diagnostics and progress updates emitted during verification.
/// Mirrors the `pbar.write`/`update`/`set_postfix` surface of the Python CLI.
pub trait Reporter {
    fn message(&mut self, msg: &str);
    fn advance(&mut self, bytes: u64);
    fn set_current_file(&mut self, name: &str);
    fn finish(&mut self);
}

/// Plain reporter used for `--no-progress` and orphan handling.
pub struct PlainReporter {
    pub current: u64,
}

impl PlainReporter {
    pub fn new() -> Self {
        Self { current: 0 }
    }
}

impl Default for PlainReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl Reporter for PlainReporter {
    fn message(&mut self, msg: &str) {
        println!("{msg}");
    }

    fn advance(&mut self, bytes: u64) {
        self.current += bytes;
    }

    fn set_current_file(&mut self, _name: &str) {}

    fn finish(&mut self) {}
}

/// indicatif-backed progress bar reporter.
pub struct BarReporter {
    bar: ProgressBar,
}

impl BarReporter {
    pub fn new(total: u64, description: &str) -> Self {
        let bar = ProgressBar::new(total);
        bar.set_style(
            ProgressStyle::with_template(
                "{msg} [{bar:40}] {bytes}/{total_bytes} [{elapsed}<{eta}, {bytes_per_sec}]",
            )
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=> "),
        );
        bar.set_message(description.to_string());
        Self { bar }
    }
}

impl Reporter for BarReporter {
    fn message(&mut self, msg: &str) {
        self.bar.println(msg);
    }

    fn advance(&mut self, bytes: u64) {
        self.bar.inc(bytes);
    }

    fn set_current_file(&mut self, name: &str) {
        self.bar.set_message(name.to_string());
    }

    fn finish(&mut self) {
        self.bar.finish_and_clear();
    }
}
