//! Remote benchmark helper for torsum. Built as a static musl binary and
//! executed on the dedicated benchmark host; it generates deterministic
//! non-sparse workloads and measures timed runs of torsum and the bundled
//! Python baseline. Not part of the published crate.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use sha1::{Digest, Sha1};

#[derive(Parser)]
#[command(
    name = "benchmark_remote",
    about = "Remote benchmark helper for torsum"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Host facts as JSON (arch, cpus, memory, filesystem of --dir).
    Info {
        /// Directory whose filesystem should be described.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Generate a deterministic workload: shared payload under `dir/data`
    /// plus one workload subdir per piece length containing manifest.torrent
    /// and workload.json.
    Gen {
        /// Output directory (created if missing).
        #[arg(long)]
        dir: PathBuf,
        /// Payload layout.
        #[arg(long, value_enum)]
        layout: Layout,
        /// Total payload bytes.
        #[arg(long)]
        bytes: u64,
        /// Number of payload files (multi layout only).
        #[arg(long, default_value_t = 8)]
        files: usize,
        /// Piece lengths; one manifest each.
        #[arg(long, value_delimiter = ',', required = true)]
        piece_length: Vec<u64>,
        /// Deterministic content seed.
        #[arg(long, default_value_t = 0x9E3779B97F4A7C15)]
        seed: u64,
    },
    /// Run the benchmark matrix over generated workloads.
    Run {
        /// Workload directories produced by `gen`.
        #[arg(long, required = true)]
        workload: Vec<PathBuf>,
        /// Path to the torsum binary.
        #[arg(long)]
        torsum: PathBuf,
        /// Directory containing the bundled Python environment
        /// (site-packages + check_by_torrent). Empty to skip the baseline.
        #[arg(long)]
        python_bundle: Option<PathBuf>,
        /// I/O modes to sweep.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "buffered,parallel,mmap,direct"
        )]
        modes: Vec<String>,
        /// Job counts to sweep.
        #[arg(long, value_delimiter = ',', default_value = "1,4,8,16,32")]
        jobs: Vec<u32>,
        /// Repetitions per configuration.
        #[arg(long, default_value_t = 3)]
        reps: u32,
        /// Append JSONL records to this file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Summarize a JSONL results file as a markdown table with medians.
    Summarize {
        /// JSONL results file produced by `run`.
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Layout {
    Single,
    Multi,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Cmd::Info { dir } => info(&dir),
        Cmd::Gen {
            dir,
            layout,
            bytes,
            files,
            piece_length,
            seed,
        } => generate(&dir, layout, bytes, files, &piece_length, seed),
        Cmd::Run {
            workload,
            torsum,
            python_bundle,
            modes,
            jobs,
            reps,
            out,
        } => run(
            &workload,
            &torsum,
            python_bundle.as_deref(),
            &modes,
            &jobs,
            reps,
            &out,
        ),
        Cmd::Summarize { input } => summarize(&input),
    };
    std::process::exit(code);
}

// ------------------------------------------------------------------
// info
// ------------------------------------------------------------------

fn info(dir: &Path) -> i32 {
    let uname = cmd_out("uname", &["-a"]);
    let cpus = fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.matches("processor").count())
        .unwrap_or(0);
    let mem = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal"))
                .map(|l| l.to_string())
        })
        .unwrap_or_default();
    let mounts = cmd_out(
        "findmnt",
        &[
            "-T",
            &dir.to_string_lossy(),
            "-o",
            "SOURCE,FSTYPE,TARGET,OPTIONS",
            "-n",
        ],
    );
    let python = cmd_out("python3", &["--version"]);
    let mut out = BTreeMap::new();
    out.insert("uname", uname.trim().to_string());
    out.insert("logical_cpus", cpus.to_string());
    out.insert("memtotal", mem.trim().to_string());
    out.insert("mount", mounts.trim().to_string());
    out.insert("python", python.trim().to_string());
    println!("{}", json_obj(&out));
    0
}

fn cmd_out(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

// ------------------------------------------------------------------
// gen: deterministic payloads + a real v1 manifest
// ------------------------------------------------------------------

/// xorshift64star: deterministic, fast, non-sparse content.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i + 8 <= buf.len() {
            buf[i..i + 8].copy_from_slice(&self.next().to_le_bytes());
            i += 8;
        }
        if i < buf.len() {
            let b = self.next().to_le_bytes();
            let tail = buf.len() - i;
            buf[i..].copy_from_slice(&b[..tail]);
        }
    }
}

/// Minimal bencode encoder for the manifest.
fn b_str(s: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", s.len()).into_bytes();
    out.extend_from_slice(s);
    out
}

fn b_int(v: u64) -> Vec<u8> {
    format!("i{v}e").into_bytes()
}

fn b_list(items: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![b'l'];
    for item in items {
        out.extend_from_slice(&item);
    }
    out.push(b'e');
    out
}

fn b_dict(pairs: Vec<(&[u8], Vec<u8>)>) -> Vec<u8> {
    let mut pairs = pairs;
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = vec![b'd'];
    for (k, v) in pairs {
        out.extend_from_slice(&b_str(k));
        out.extend_from_slice(&v);
    }
    out.push(b'e');
    out
}

fn generate(
    dir: &Path,
    layout: Layout,
    bytes: u64,
    files: usize,
    piece_lengths: &[u64],
    seed: u64,
) -> i32 {
    // Shared payload for all piece-length variants. Single layout resolves
    // to the file `dir/data`; multi layout to the directory `dir/data/`.
    let data_dir = dir.join("data");
    if let Err(e) = fs::create_dir_all(dir) {
        eprintln!("gen: {e}");
        return 2;
    }
    if layout == Layout::Multi {
        if let Err(e) = fs::create_dir_all(&data_dir) {
            eprintln!("gen: {e}");
            return 2;
        }
    }

    let count = match layout {
        Layout::Single => 1,
        Layout::Multi => files.max(1),
    };
    let base = bytes / count as u64;
    let mut sizes: Vec<u64> = vec![base; count];
    *sizes.last_mut().unwrap() += bytes - base * count as u64;

    let mut rng = Rng(seed);
    let mut names = Vec::new();
    let mut buf = vec![0u8; 8 << 20];
    for (i, size) in sizes.iter().enumerate() {
        let name = match layout {
            Layout::Single => "data".to_string(),
            Layout::Multi => format!("file-{i:04}.bin"),
        };
        let path = match layout {
            Layout::Single => data_dir.clone(),
            Layout::Multi => data_dir.join(&name),
        };
        let mut f = match fs::File::create(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("gen: create {}: {e}", path.display());
                return 2;
            }
        };
        let mut left = *size;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            rng.fill(&mut buf[..take]);
            if let Err(e) = f.write_all(&buf[..take]) {
                eprintln!("gen: write {}: {e}", path.display());
                return 2;
            }
            left -= take as u64;
        }
        names.push((name, *size));
    }

    // One workload dir per piece length; payload is shared via workload.json.
    for &piece_length in piece_lengths {
        let mut pieces = Vec::new();
        let mut piece_buf = Vec::with_capacity(piece_length as usize);
        let mut read_buf = vec![0u8; 4 << 20];
        for (name, _) in &names {
            let path = match layout {
                Layout::Single => data_dir.clone(),
                Layout::Multi => data_dir.join(name),
            };
            let mut f = match fs::File::open(&path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("gen: read {}: {e}", path.display());
                    return 2;
                }
            };
            loop {
                use std::io::Read;
                let n = match f.read(&mut read_buf) {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("gen: read {}: {e}", path.display());
                        return 2;
                    }
                };
                if n == 0 {
                    break;
                }
                piece_buf.extend_from_slice(&read_buf[..n]);
                while piece_buf.len() >= piece_length as usize {
                    let digest = sha1(&piece_buf[..piece_length as usize]);
                    pieces.extend_from_slice(&digest);
                    piece_buf.drain(..piece_length as usize);
                }
            }
        }
        if !piece_buf.is_empty() {
            pieces.extend_from_slice(&sha1(&piece_buf));
        }

        let mut info = vec![
            (&b"name"[..], b_str(b"data")),
            (&b"piece length"[..], b_int(piece_length)),
            (&b"pieces"[..], b_str(&pieces)),
        ];
        match layout {
            Layout::Single => info.push((&b"length"[..], b_int(sizes[0]))),
            Layout::Multi => {
                let file_entries = names
                    .iter()
                    .map(|(name, size)| {
                        b_dict(vec![
                            (&b"length"[..], b_int(*size)),
                            (&b"path"[..], b_list(vec![b_str(name.as_bytes())])),
                        ])
                    })
                    .collect();
                info.push((&b"files"[..], b_list(file_entries)));
            }
        }
        let torrent = b_dict(vec![(&b"info"[..], b_dict(info))]);
        let wdir = dir.join(format!("pl-{piece_length}"));
        if let Err(e) = fs::create_dir_all(&wdir) {
            eprintln!("gen: {e}");
            return 2;
        }
        if let Err(e) = fs::write(wdir.join("manifest.torrent"), &torrent) {
            eprintln!("gen: manifest: {e}");
            return 2;
        }
        let meta = format!(
            "{{\"layout\":\"{}\",\"piece_length\":{piece_length},\"payload_bytes\":{bytes},\
\"file_count\":{count},\"seed\":{seed},\"path\":\"{}\",\"root\":\"data\"}}",
            match layout {
                Layout::Single => "single",
                Layout::Multi => "multi",
            },
            // --path is the resolution root: for single-file torrents the
            // directory holding `data`, for multi the root dir `data`.
            match layout {
                Layout::Single => dir.display().to_string(),
                Layout::Multi => data_dir.display().to_string(),
            }
        );
        if let Err(e) = fs::write(wdir.join("workload.json"), &meta) {
            eprintln!("gen: meta: {e}");
            return 2;
        }
    }
    println!(
        "generated {bytes} bytes across {count} file(s) in {} for {} piece length(s)",
        data_dir.display(),
        piece_lengths.len()
    );
    0
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

// ------------------------------------------------------------------
// run: measured invocations with rusage
// ------------------------------------------------------------------

#[derive(Default)]
struct Rusage {
    wall_s: f64,
    cpu_s: f64,
    rss_kib: u64,
}

/// Spawn a command, wait via wait4 to capture rusage, return exit code.
#[cfg(target_os = "linux")]
fn measure(mut cmd: Command) -> std::io::Result<(i32, Rusage)> {
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let start = Instant::now();
    let child = cmd.spawn()?;
    let pid = child.id() as i32;

    let mut status: i32 = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: pid is a live child of this process; wait4 reaps it.
    let r = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
    let wall = start.elapsed().as_secs_f64();
    std::mem::forget(child); // already reaped by wait4
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    let cpu = ru.ru_utime.tv_sec as f64
        + ru.ru_utime.tv_usec as f64 / 1e6
        + ru.ru_stime.tv_sec as f64
        + ru.ru_stime.tv_usec as f64 / 1e6;
    Ok((
        code,
        Rusage {
            wall_s: wall,
            cpu_s: cpu,
            rss_kib: ru.ru_maxrss as u64,
        },
    ))
}

/// Non-Linux fallback: wall time only, no rusage.
#[cfg(not(target_os = "linux"))]
fn measure(mut cmd: Command) -> std::io::Result<(i32, Rusage)> {
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let start = Instant::now();
    let status = cmd.status()?;
    Ok((
        status.code().unwrap_or(-1),
        Rusage {
            wall_s: start.elapsed().as_secs_f64(),
            cpu_s: 0.0,
            rss_kib: 0,
        },
    ))
}

struct Workload {
    dir: PathBuf,
    path: PathBuf,
    layout: String,
    piece_length: u64,
    payload_bytes: u64,
    file_count: u64,
}

/// Read `key` from a flat JSON object produced by this helper. Values are
/// either quoted strings or bare numbers.
fn json_get<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\":");
    let pos = text.find(&marker)? + marker.len();
    let tail = text[pos..].trim_start();
    if let Some(rest) = tail.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(&rest[..end])
    } else {
        let end = tail
            .find(|c: char| [',', '}'].contains(&c))
            .unwrap_or(tail.len());
        Some(tail[..end].trim_end())
    }
}

fn load_workload(dir: &Path) -> Option<Workload> {
    let meta = fs::read_to_string(dir.join("workload.json")).ok()?;
    let get = |key: &str| json_get(&meta, key).map(str::to_string);
    let path = get("path").map(PathBuf::from)?;
    Some(Workload {
        dir: dir.to_path_buf(),
        path,
        layout: get("layout")?,
        piece_length: get("piece_length")?.parse().ok()?,
        payload_bytes: get("payload_bytes")?.parse().ok()?,
        file_count: get("file_count")?.parse().ok()?,
    })
}

fn run(
    workloads: &[PathBuf],
    torsum: &Path,
    python_bundle: Option<&Path>,
    modes: &[String],
    jobs: &[u32],
    reps: u32,
    out: &Path,
) -> i32 {
    let mut log = match fs::OpenOptions::new().create(true).append(true).open(out) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("run: open {}: {e}", out.display());
            return 2;
        }
    };
    let torsum_version = cmd_out(torsum.to_str().unwrap_or("torsum"), &["--version"]);

    for dir in workloads {
        let Some(w) = load_workload(dir) else {
            eprintln!("run: {} has no workload.json, skipping", dir.display());
            continue;
        };
        let manifest = dir.join("manifest.torrent");
        let data = w.path.clone();

        // Warm-up pass per workload (outside timing) so runs are labeled
        // warm-cache; storage cold state is not established here.
        let warm = Command::new(torsum)
            .arg(&manifest)
            .arg(&data)
            .arg("--no-progress")
            .arg("--io-mode")
            .arg("buffered")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        eprintln!(
            "warm-up {}: exit {:?}",
            dir.display(),
            warm.map(|s| s.code())
        );

        // Python baseline: one run per workload (single-threaded reader).
        if let Some(bundle) = python_bundle {
            for rep in 0..reps {
                let mut cmd = Command::new("python3");
                cmd.arg("-m")
                    .arg("check_by_torrent")
                    .arg(&manifest)
                    .arg(&data)
                    .arg("--no-progress")
                    .env("PYTHONPATH", bundle)
                    .env("PYTHONNOUSERSITE", "1")
                    .current_dir(dir);
                record(&mut log, "python", "-", 0, &w, rep, measure(cmd));
            }
        }

        // Deterministic varied order: rotate the (mode, jobs) grid by rep.
        let mut grid: Vec<(&String, u32)> = modes
            .iter()
            .flat_map(|m| jobs.iter().map(move |&j| (m, j)))
            .collect();
        for rep in 0..reps {
            grid.rotate_left(1);
            for (mode, j) in &grid {
                let mut cmd = Command::new(torsum);
                cmd.arg(&manifest)
                    .arg(&data)
                    .arg("--no-progress")
                    .arg("--io-mode")
                    .arg(*mode)
                    .arg("--jobs")
                    .arg(j.to_string());
                record(&mut log, "torsum", mode, *j, &w, rep, measure(cmd));
            }
        }
    }

    fn record(
        log: &mut fs::File,
        tool: &str,
        mode: &str,
        jobs: u32,
        w: &Workload,
        rep: u32,
        measured: std::io::Result<(i32, Rusage)>,
    ) {
        let (code, ru, err) = match measured {
            Ok((c, r)) => (c, r, String::new()),
            Err(e) => (-2, Rusage::default(), e.to_string()),
        };
        let mib_s = if ru.wall_s > 0.0 {
            (w.payload_bytes as f64 / 1048576.0) / ru.wall_s
        } else {
            0.0
        };
        let ok = code == 0;
        let line = format!(
            "{{\"tool\":\"{tool}\",\"mode\":\"{mode}\",\"jobs\":{jobs},\"rep\":{rep},\
\"layout\":\"{}\",\"piece_length\":{},\"payload_bytes\":{},\"file_count\":{},\
\"workload\":\"{}\",\"wall_s\":{:.4},\"cpu_s\":{:.4},\"rss_kib\":{},\"exit\":{},\
\"ok\":{},\"mib_s\":{:.1},\"cache\":\"warm\",\"error\":\"{}\"}}",
            w.layout,
            w.piece_length,
            w.payload_bytes,
            w.file_count,
            w.dir.display(),
            ru.wall_s,
            ru.cpu_s,
            ru.rss_kib,
            code,
            ok,
            mib_s,
            err
        );
        let _ = writeln!(log, "{line}");
        eprintln!("{line}");
        if !ok {
            eprintln!("  !! non-zero exit {code} for {tool} {mode} jobs={jobs}");
        }
    }
    eprintln!("torsum: {}", torsum_version.trim());
    0
}

// ------------------------------------------------------------------
// summarize: median throughput per (tool, mode, jobs, workload) cell
// ------------------------------------------------------------------

fn summarize(input: &Path) -> i32 {
    let Ok(text) = fs::read_to_string(input) else {
        eprintln!("summarize: cannot read {}", input.display());
        return 2;
    };
    // Group mib_s values by cell key; cells are only included when all
    // runs exited cleanly.
    let mut cells: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut skips = 0usize;
    for line in text.lines() {
        let get = |key: &str| json_get(line, key).map(str::to_string);
        let ok = get("ok").as_deref() == Some("true");
        let Some(mib) = get("mib_s").and_then(|v| v.parse::<f64>().ok()) else {
            skips += 1;
            continue;
        };
        if !ok {
            skips += 1;
            continue;
        }
        let key = format!(
            "{} | {} | j{} | {} pl{} {}",
            get("tool").unwrap_or_default(),
            get("mode").unwrap_or_default(),
            get("jobs").unwrap_or_default(),
            get("layout").unwrap_or_default(),
            get("piece_length").unwrap_or_default(),
            get("workload").unwrap_or_default()
        );
        cells.entry(key).or_default().push(mib);
    }
    println!("| cell | n | median MiB/s | min | max |");
    println!("|---|---|---|---|---|");
    for (key, v) in cells.iter_mut() {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = v.len();
        let median = v[n / 2];
        println!(
            "| {key} | {n} | {:.1} | {:.1} | {:.1} |",
            median,
            v[0],
            v[n - 1]
        );
    }
    if skips > 0 {
        eprintln!("summarize: {skips} record(s) skipped (non-OK or missing data)");
    }
    0
}

fn json_obj(map: &BTreeMap<&str, String>) -> String {
    let inner: Vec<String> = map
        .iter()
        .map(|(k, v)| {
            format!(
                "\"{k}\":\"{}\"",
                v.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        })
        .collect();
    format!("{{{}}}", inner.join(","))
}
