//! Commands for the MLS spike of work package SRV-002 (`spikes/mls`, a Cargo workspace of its own; see its REPORT.md).
//!
//! - [`verify_steps`]: the spike's part of `cargo xtask verify` after the server's steps (format, Clippy, tests, documentation, and cargo deny with the spike's own `spikes/mls/deny.toml`, which is the server's `deny.toml`, byte for byte, plus one line for each advisory exception that the owner accepted for the spike only, none since December 2026; a test below checks exactly that). The supply-chain checks at the very start of `verify` (exact pins, and the age and checksum of every package version a change adds to its `Cargo.lock`) cover the spike's workspace ([`workspace`]) too: they find it by its `Cargo.lock`.
//! - `mls-spike-wasm [node | chromium]`: the spike's tests in WebAssembly, in Node.js and in headless Chromium.
//! - `mls-spike-bench <native | node | chromium>`: the measurements of the report.
//! - `mls-spike-wasm-size`: the size of the WebAssembly a web client would download.
//!
//! The WebAssembly commands use the pinned tools that `scripts/dev-setup.sh` installs under `$BAYAN_TOOLS_DIR` (default `~/.local/share/bayandocs/server-tools`).

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, cargo, step};

const WASM_TARGET: &str = "wasm32-unknown-unknown";

/// The platforms cargo deny checks the spike's dependencies for. Checking each real build target, instead of every `cfg` at once, skips dependencies that only custom `cfg` flags switch on and that are never built: libcrux's Valgrind constant-time test hook (`crabgrind`, which compiles C code) and its proof-extraction macros, and wasm-bindgen-test's coverage runtime (`minicov`, also C).
const DENY_TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    WASM_TARGET,
];

/// Where the spike runs its WebAssembly tests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    Node,
    /// On the page's main thread.
    Chromium,
    /// In a dedicated Web Worker, where the web app will run the engine and its MLS client (bayan-web never calls the engine from the main thread). The measurements run here: a computation that blocks the page's main thread for more than 30 seconds makes chromedriver lose contact with the page.
    ChromiumWorker,
}

impl Host {
    fn name(self) -> &'static str {
        match self {
            Host::Node => "Node.js",
            Host::Chromium => "headless Chromium",
            Host::ChromiumWorker => "headless Chromium, in a dedicated worker",
        }
    }
}

/// The folder of the spike's Cargo workspace, which has its own `Cargo.lock`.
fn workspace(root: &Path) -> PathBuf {
    root.join("spikes").join("mls")
}

fn spike_manifest(root: &Path) -> PathBuf {
    workspace(root).join("Cargo.toml")
}

/// A Cargo command for the spike's workspace.
fn spike_cargo(root: &Path, args: &[&str]) -> Command {
    let mut command = cargo(args);
    command.arg("--manifest-path").arg(spike_manifest(root));
    command
}

/// The spike's part of the verification gate, run by `cargo xtask verify` after the server's own steps.
pub fn verify_steps(root: &Path) -> Result {
    let manifest = spike_manifest(root);
    step(
        "MLS spike: format",
        cargo(&["fmt", "--all", "--check", "--manifest-path"]).arg(&manifest),
    )?;
    step(
        "MLS spike: lint",
        spike_cargo(
            root,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--locked",
            ],
        )
        .args(["--", "-D", "warnings"]),
    )?;
    step(
        "MLS spike: test",
        &mut spike_cargo(root, &["test", "--workspace", "--all-features", "--locked"]),
    )?;
    step(
        "MLS spike: documentation",
        spike_cargo(
            root,
            &[
                "doc",
                "--workspace",
                "--all-features",
                "--no-deps",
                "--locked",
            ],
        )
        .env("RUSTDOCFLAGS", "-D warnings"),
    )?;
    // The spike's own policy: the server's, plus one line for each advisory exception that only the spike needs (none since December 2026). The server's audit (`cargo xtask verify`) reads the root `deny.toml`, whose list of exceptions is empty.
    let config = workspace(root).join("deny.toml");
    for target in DENY_TARGETS {
        step(
            &format!("MLS spike: dependency policy (cargo deny) for {target}"),
            cargo(&["deny", "--manifest-path"])
                .arg(&manifest)
                .arg("--config")
                .arg(&config)
                .args(["--locked", "--all-features", "--target", target, "check"]),
        )?;
    }
    Ok(())
}

/// The directory `scripts/dev-setup.sh` installs the WebAssembly tools into.
fn tools_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("BAYAN_TOOLS_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let data = match std::env::var_os("XDG_DATA_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("set HOME or BAYAN_TOOLS_DIR")?)
            .join(".local")
            .join("share"),
    };
    Ok(data.join("bayandocs").join("server-tools"))
}

/// One of the pinned tools, or an error saying how to install it.
fn tool(tools: &Path, name: &str, program: &str) -> Result<PathBuf> {
    let path = tools.join(name).join(program);
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{} is missing; install it with `scripts/dev-setup.sh {name}`",
            path.display()
        ))
    }
}

/// Configures a `cargo test --target wasm32-unknown-unknown` command to run in `host` with the pinned tools.
fn configure_host(command: &mut Command, root: &Path, host: Host) -> Result {
    let tools = tools_dir()?;
    command
        .env(
            "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER",
            tool(&tools, "wasm-bindgen", "wasm-bindgen-test-runner")?,
        )
        // The benchmarks run for minutes; the tests take seconds.
        .env("WASM_BINDGEN_TEST_TIMEOUT", "3600");
    match host {
        Host::Node => {
            let node = tool(&tools, "node", "node")?;
            let node_dir = node.parent().ok_or("node has no directory")?.to_path_buf();
            let mut path = vec![node_dir];
            path.extend(std::env::split_paths(
                &std::env::var_os("PATH").unwrap_or_default(),
            ));
            command.env(
                "PATH",
                std::env::join_paths(path).map_err(|error| error.to_string())?,
            );
        }
        Host::Chromium | Host::ChromiumWorker => {
            let browser = tool(&tools, "chrome-headless-shell", "chrome-headless-shell")?;
            let browser = browser
                .to_str()
                .ok_or("the browser's path is not valid UTF-8")?;
            if browser.contains(['"', '\\']) {
                return Err("the browser's path must not contain quotes or backslashes".to_owned());
            }
            // wasm-bindgen-test-runner merges these WebDriver capabilities into its own (it adds headless mode itself).
            let config_dir = root
                .join("spikes")
                .join("mls")
                .join("target")
                .join("wasm-test");
            std::fs::create_dir_all(&config_dir)
                .map_err(|error| format!("cannot create {}: {error}", config_dir.display()))?;
            let config = config_dir.join("webdriver.json");
            std::fs::write(
                &config,
                format!("{{\"goog:chromeOptions\": {{\"binary\": \"{browser}\"}}}}\n"),
            )
            .map_err(|error| format!("cannot write {}: {error}", config.display()))?;
            // The runner checks WASM_BINDGEN_USE_BROWSER before WASM_BINDGEN_USE_DEDICATED_WORKER, so exactly one is set.
            let mode = if host == Host::Chromium {
                "WASM_BINDGEN_USE_BROWSER"
            } else {
                "WASM_BINDGEN_USE_DEDICATED_WORKER"
            };
            command
                .env(mode, "1")
                .env(
                    "CHROMEDRIVER",
                    tool(&tools, "chromedriver", "chromedriver")?,
                )
                .env("WASM_BINDGEN_TEST_WEBDRIVER_JSON", config);
        }
    }
    Ok(())
}

fn hosts(args: &[&str]) -> Result<Vec<Host>> {
    match args {
        [] => Ok(vec![Host::Node, Host::Chromium]),
        ["node"] => Ok(vec![Host::Node]),
        ["chromium"] => Ok(vec![Host::Chromium]),
        _ => Err("usage: cargo xtask mls-spike-wasm [node | chromium]".to_owned()),
    }
}

/// `cargo xtask mls-spike-wasm [node | chromium]`: every spike test, compiled to WebAssembly and run in Node.js, in headless Chromium, or both.
pub fn wasm_tests(root: &Path, args: &[&str]) -> Result {
    for host in hosts(args)? {
        let mut command = spike_cargo(
            root,
            &[
                "test",
                "--workspace",
                "--all-features",
                "--locked",
                "--release",
                "--target",
                WASM_TARGET,
            ],
        );
        configure_host(&mut command, root, host)?;
        step(
            &format!("MLS spike: tests in {}", host.name()),
            &mut command,
        )?;
    }
    Ok(())
}

/// `cargo xtask mls-spike-bench <native | node | chromium>`: the measurements, natively or in WebAssembly (in Chromium, in a dedicated worker).
pub fn bench(root: &Path, args: &[&str]) -> Result {
    let host = match args {
        ["native"] => {
            return step(
                "MLS spike: measurements, native",
                &mut spike_cargo(
                    root,
                    &[
                        "run",
                        "--release",
                        "--locked",
                        "--all-features",
                        "--package",
                        "bayan-mls-spike",
                        "--bin",
                        "mls-bench",
                    ],
                ),
            );
        }
        ["node"] => Host::Node,
        ["chromium"] => Host::ChromiumWorker,
        _ => {
            return Err("usage: cargo xtask mls-spike-bench <native | node | chromium>".to_owned());
        }
    };
    let mut command = spike_cargo(
        root,
        &[
            "test",
            "--release",
            "--locked",
            "--all-features",
            "--package",
            "bayan-mls-spike",
            "--target",
            WASM_TARGET,
            "--test",
            "bench",
        ],
    );
    command.args(["--", "--include-ignored", "--nocapture", "bench_full"]);
    configure_host(&mut command, root, host)?;
    step(
        &format!("MLS spike: measurements in {}", host.name()),
        &mut command,
    )
}

/// `cargo xtask mls-spike-wasm-size`: builds the spike's WebAssembly client (the exports of `wasm_api`) as a web page would load it, processed by wasm-bindgen, and reports its size, raw and compressed with gzip -9, for each build profile and with or without the provisional post-quantum suite.
pub fn wasm_size(root: &Path) -> Result {
    let tools = tools_dir()?;
    let wasm_bindgen = tool(&tools, "wasm-bindgen", "wasm-bindgen")?;
    let target_dir = root.join("spikes").join("mls").join("target");
    let mut lines = Vec::new();
    for (profile, directory) in [("release", "release"), ("release-size", "release-size")] {
        for features in [None, Some("provisional-pq")] {
            let mut build = spike_cargo(
                root,
                &[
                    "build",
                    "--locked",
                    "--package",
                    "bayan-mls-spike",
                    "--lib",
                    "--target",
                    WASM_TARGET,
                    "--profile",
                    profile,
                ],
            );
            if let Some(features) = features {
                build.args(["--features", features]);
            }
            step(
                &format!("MLS spike: WebAssembly build ({profile}, features {features:?})"),
                &mut build,
            )?;
            let input = target_dir
                .join(WASM_TARGET)
                .join(directory)
                .join("bayan_mls_spike.wasm");
            let output_dir = target_dir
                .join("wasm-size")
                .join(format!("{profile}-{}", features.unwrap_or("default")));
            crate::remove_if_exists(&output_dir)?;
            step(
                "wasm-bindgen",
                Command::new(&wasm_bindgen)
                    .args(["--target", "web", "--out-dir"])
                    .arg(&output_dir)
                    .arg(&input),
            )?;
            let wasm = output_dir.join("bayan_mls_spike_bg.wasm");
            let raw = std::fs::metadata(&wasm)
                .map_err(|error| format!("cannot read {}: {error}", wasm.display()))?
                .len();
            let gzip = Command::new("gzip")
                .args(["-9", "--stdout", "--no-name"])
                .arg(&wasm)
                .output()
                .map_err(|error| format!("cannot run gzip: {error}"))?;
            if !gzip.status.success() {
                return Err("gzip failed".to_owned());
            }
            lines.push(format!(
                "| {profile} | {} | {raw} | {} |",
                features.unwrap_or("default"),
                gzip.stdout.len()
            ));
        }
    }
    eprintln!("| profile | features | WebAssembly bytes | gzip -9 bytes |");
    eprintln!("|---|---|---|---|");
    for line in lines {
        eprintln!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The advisories that the owner accepted for the MLS spike only, in the order of their lines in `spikes/mls/deny.toml`: none. The spike had two, RUSTSEC-2026-0387 (a timing leak in crypto-bigint 0.5.5, accepted on 2026-10-27, bayan-server#8) and RUSTSEC-2026-0620 (a bug in the AVX-512 backend of curve25519-dalek 4.1.3, accepted on 2026-12-07, SEC-SERVER); December 2026's dependency session (DEP-2026-12) moved the spike to OpenMLS 0.10, whose crypto provider and credential crates need neither crate version, and removed both. So `spikes/mls/deny.toml` is the root `deny.toml`, byte for byte. A new exception needs the owner's acceptance, and changes this list, the spike's file, the comment both files share, `AGENTS.md`, `spikes/README.md` and the tests below that expect none, in one reviewed pull request.
    const SPIKE_ADVISORIES: [&str; 0] = [];

    /// The server's policy (the root `deny.toml`) and the spike's (`spikes/mls/deny.toml`), as checked out.
    const SERVER_POLICY: &str = include_str!("../../deny.toml");
    const SPIKE_POLICY: &str = include_str!("../../spikes/mls/deny.toml");

    /// Checks that `spike` is `server` byte for byte, except for exactly one added line for each of `spike_advisories` (for the real files `SPIKE_ADVISORIES`; the tests also pass a made-up list), in that order and one after the other, inside the `ignore` list of `[advisories]` (after its line `ignore = [` and before the line `]` that closes it), and that each of these lines is exactly `  { id = "<advisory>", reason = "…" },` with a reason that contains no `"` and no `\`, so that each line holds its one exception and nothing else: no further exception, as a table or a bare string, and no other key. With no advisory in `spike_advisories`, as for the real files today, the two files must be equal, byte for byte. Also checks that the `ignore` list of `server` is empty, its line `ignore = [` directly followed by the line `]`, so that the server's own audit has no advisory exception, whatever an entry there would hold and however it would write an ID (a TOML escape such as `\u0030` writes the same ID with other characters). The server keeps no advisory exception of its own: one that a future security alert needs changes this check in a reviewed pull request, together with the owner's acceptance, and so does a further exception for the spike. It reads both files line by line, so it also refuses `'''` and `"""`, which open and close multi-line strings, on every line of `server` that is not a comment: a multi-line string could hide a fake `ignore = [` and `]` while a real list follows. Its job is narrow: keep the spike's exceptions out of the server's audit, and keep the two files in step. It does not judge the policy that both files share: a setting in both, such as a crate excluded from the graph, changes what both audits see, and the security review that CODEOWNERS requires for every change to either file is where such a weakening is caught.
    fn check_spike_policy(
        server: &str,
        spike: &str,
        spike_advisories: &[&str],
    ) -> Result<(), String> {
        let server_lines: Vec<&str> = server.split_inclusive('\n').collect();
        let spike_lines: Vec<&str> = spike.split_inclusive('\n').collect();
        // This check reads the files line by line, which a multi-line string could deceive, for example by hiding a fake `ignore = [` and `]` while a real list follows: it refuses their delimiters outside comments. The spike's file must equal the root's but for its added lines, whose strict form below keeps each reason inside one basic string, so they cannot open a multi-line string either.
        if let Some(index) = server_lines.iter().position(|line| {
            !line.trim_start().starts_with('#') && (line.contains("'''") || line.contains("\"\"\""))
        }) {
            return Err(format!(
                "line {} of the root deny.toml holds ''' or \"\"\", which open and close multi-line strings; this check reads the file line by line, so it refuses them outside comments",
                index + 1
            ));
        }
        // The `ignore` list of `[advisories]`, as the root file lays it out.
        let line_is = |line: &str, text: &str| line.trim_end_matches(['\n', '\r']) == text;
        let advisories = server_lines
            .iter()
            .position(|line| line_is(line, "[advisories]"))
            .ok_or("the root deny.toml has no line `[advisories]`")?;
        let open = advisories
            + server_lines[advisories..]
                .iter()
                .position(|line| line_is(line, "ignore = ["))
                .ok_or("the root deny.toml has no line `ignore = [` after `[advisories]`")?;
        if server_lines[advisories + 1..open]
            .iter()
            .any(|line| line.trim_start().starts_with('['))
        {
            return Err(
                "the root deny.toml's line `ignore = [` is not in the [advisories] table"
                    .to_owned(),
            );
        }
        let close = open
            + server_lines[open..]
                .iter()
                .position(|line| line_is(line, "]"))
                .ok_or("the root deny.toml's `ignore` list has no closing line `]`")?;
        // The server keeps no advisory exception of its own: its list is empty, whatever an entry would hold and however it would write an ID.
        if close != open + 1 {
            return Err(
                "the root deny.toml's `ignore` list in [advisories] is not empty: the server keeps no advisory exception of its own, so its line `ignore = [` must be followed directly by the line `]`"
                    .to_owned(),
            );
        }
        // The spike's file is the root's, with one line for each of `spike_advisories` added where the root's list closes (none for the real files today, so the two files must be equal); every other line must be the root file's.
        let count = spike_advisories.len();
        if spike_lines.len() != server_lines.len() + count {
            return Err(format!(
                "spikes/mls/deny.toml has {} lines and the root deny.toml {}; it must have exactly {count} lines more, one for each of the spike's advisory exceptions",
                spike_lines.len(),
                server_lines.len()
            ));
        }
        let added = close;
        if spike_lines[..added] != server_lines[..added]
            || spike_lines[added + count..] != server_lines[added..]
        {
            return Err(if count == 0 {
                "spikes/mls/deny.toml differs from the root deny.toml: the spike has no advisory exception of its own, so the two files must be equal, byte for byte".to_owned()
            } else {
                format!(
                    "spikes/mls/deny.toml differs from the root deny.toml in more than its {count} added lines, one after the other inside the `ignore` list of [advisories]"
                )
            });
        }
        // Each added line holds exactly its one exception, in the order of `spike_advisories`.
        for (offset, advisory) in spike_advisories.iter().enumerate() {
            let line = spike_lines[added + offset].trim_end_matches(['\n', '\r']);
            let reason = line
                .strip_prefix(&format!("  {{ id = \"{advisory}\", reason = \""))
                .and_then(|rest| rest.strip_suffix("\" },"))
                .ok_or_else(|| {
                    format!(
                        "line {} of spikes/mls/deny.toml must be exactly `  {{ id = \"{advisory}\", reason = \"…\" }},`, not `{line}`",
                        added + offset + 1
                    )
                })?;
            if reason.is_empty() || reason.contains(['"', '\\']) {
                return Err(format!(
                    "the reason of {advisory} must be a non-empty string without `\"` or `\\`, not `{reason}`"
                ));
            }
        }
        Ok(())
    }

    /// The spike's audit reads `spikes/mls/deny.toml` and the server's the root `deny.toml`: the two must stay one policy, apart from the exceptions that the owner accepted for the spike only, so that every other rule of the server's policy holds for the spike too, the exceptions never cover the server, and nothing else can join them unnoticed.
    #[test]
    fn the_spike_policy_is_the_servers_plus_its_advisory_exceptions() {
        assert_eq!(
            check_spike_policy(SERVER_POLICY, SPIKE_POLICY, &SPIKE_ADVISORIES),
            Ok(())
        );
    }

    /// The MLS spike's lockfile, as checked out.
    const SPIKE_LOCKFILE: &str = include_str!("../../spikes/mls/Cargo.lock");

    /// Checks the curve25519-dalek entries of `lockfile`: every one must be 5.1.0 or later, which fix RUSTSEC-2026-0620. Until December 2026 the spike had an exception for that advisory, accepted for curve25519-dalek 4.1.3 only, and this check let 4.1.3 through; OpenMLS 0.10 took 4.1.3 out of the spike's lockfile, and the exception went with it. cargo deny now fails on an affected version in the dependency graph that it checks for each build target, but not on one that only the lockfile holds (Cargo also resolves the optional dependencies that a feature names only weakly, which no build compiles; see `spikes/mls/Cargo.toml`), so this check reads the whole lockfile and refuses every affected version (1.1.0 to 5.0.0, and the pre-releases of 5.1.0), 4.1.3 included. It also fails when it finds no curve25519-dalek at all, which could mean that it read the file wrongly: if the spike no longer needs the crate, a reviewed pull request may remove this check.
    ///
    /// It reads the file with [`lockfile_packages`], which accepts only the layout Cargo writes and refuses every other line, so that no other spelling of an entry can hide it from this check, whatever the gate's other checks read.
    fn check_curve25519_dalek(lockfile: &str) -> Result<(), String> {
        let mut found = false;
        for (name, version) in lockfile_packages(lockfile)? {
            if name != "curve25519-dalek" {
                continue;
            }
            found = true;
            let unreadable = || format!("cannot read the version {version} of curve25519-dalek");
            let (release, pre_release) = match version.split_once('-') {
                Some((release, pre_release)) => (release, Some(pre_release)),
                None => (version, None),
            };
            let numbers = release
                .split('.')
                .map(str::parse::<u64>)
                .collect::<Result<Vec<u64>, _>>()
                .map_err(|_| unreadable())?;
            let [major, minor, patch] = numbers[..] else {
                return Err(unreadable());
            };
            // 5.1.0 and later fix RUSTSEC-2026-0620; a pre-release of 5.1.0 comes before 5.1.0.
            let fixed = (major, minor, patch) > (5, 1, 0)
                || ((major, minor, patch) == (5, 1, 0) && pre_release.is_none());
            if !fixed {
                return Err(format!(
                    "spikes/mls/Cargo.lock has curve25519-dalek {version}, which RUSTSEC-2026-0620 affects, and the spike has no exception for it; move it to 5.1.0 or later"
                ));
            }
        }
        if !found {
            return Err("spikes/mls/Cargo.lock has no curve25519-dalek at all: if that is so, this check has nothing left to guard, and a reviewed pull request may remove it; otherwise this check has misread the file".to_owned());
        }
        Ok(())
    }

    /// The name and the version of each `[[package]]` entry of the spike's lockfile, in order, read with the rules of the age check's reader (`parse` in `xtask/src/supply_chain/cargo_lock.rs`). This module cannot call that reader: it is private to `supply_chain/`, whose code bayan-core shares and which stays as it is, so change this reader together with it.
    ///
    /// Cargo writes the file in one layout but reads it as TOML, which can write the same entry in many other ways: a literal string such as `'curve25519-dalek'`, an escape in a string, a quoted key such as `"name"`, a comment after a value, other spacing, or another spelling of a table header. A reader that skipped what it does not understand could miss an entry that Cargo reads, so this one accepts exactly the layout Cargo writes, line by line as `str::lines` splits the file (Windows line endings included), and refuses anything else:
    ///
    /// - comment lines at the top, then `version = 3` or `version = 4`;
    /// - `[[package]]` lines, each followed by its entry's `name`, `version`, `source` and `checksum` as `key = "text"` lines, where the text is printable ASCII without `"` or a backslash, and by `dependencies = [`, one ` "…",` line per dependency and `]`;
    /// - blank lines between them.
    ///
    /// Every entry must have exactly one name and one version.
    fn lockfile_packages(lockfile: &str) -> Result<Vec<(&str, &str)>, String> {
        let mut packages = Vec::new();
        // The entry being read, or `None` before the first.
        let mut current: Option<LockfileEntry<'_>> = None;
        let mut in_list = false;
        let mut format_version = false;
        for (index, line) in lockfile.lines().enumerate() {
            let number = index + 1;
            let unexpected = || {
                format!(
                    "line {number} of spikes/mls/Cargo.lock, `{line}`, is not part of the layout Cargo writes, so this check cannot be sure how Cargo reads it"
                )
            };
            if !line.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
                return Err(format!(
                    "line {number} of spikes/mls/Cargo.lock has a tab or a character outside printable ASCII"
                ));
            }
            if in_list {
                if line == "]" {
                    in_list = false;
                } else if line
                    .strip_prefix(' ')
                    .and_then(|item| item.strip_suffix(','))
                    .and_then(cargo_string)
                    .is_none()
                {
                    return Err(unexpected());
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                // Cargo's own comment comes first; a comment anywhere else is not Cargo's.
                if format_version || current.is_some() {
                    return Err(unexpected());
                }
                continue;
            }
            if line == "[[package]]" {
                if !format_version {
                    return Err(format!(
                        "line {number} of spikes/mls/Cargo.lock starts a [[package]] before the `version = …` line"
                    ));
                }
                if let Some(entry) = current.take() {
                    packages.push(entry.finish()?);
                }
                current = Some(LockfileEntry {
                    line: number,
                    ..LockfileEntry::default()
                });
                continue;
            }
            let (key, value) = line.split_once(" = ").ok_or_else(unexpected)?;
            let Some(entry) = current.as_mut() else {
                // Before the first entry, only the format version.
                if key == "version" && !format_version && matches!(value, "3" | "4") {
                    format_version = true;
                    continue;
                }
                return Err(unexpected());
            };
            match key {
                "dependencies" if value == "[" && !entry.dependencies => {
                    entry.dependencies = true;
                    in_list = true;
                }
                "name" | "version" | "source" | "checksum" => {
                    let value = cargo_string(value).ok_or_else(unexpected)?;
                    let slot = match key {
                        "name" => &mut entry.name,
                        "version" => &mut entry.version,
                        "source" => &mut entry.source,
                        _ => &mut entry.checksum,
                    };
                    if slot.replace(value).is_some() {
                        return Err(format!(
                            "line {number} of spikes/mls/Cargo.lock: `{key}` appears twice in one [[package]]"
                        ));
                    }
                }
                _ => return Err(unexpected()),
            }
        }
        if in_list {
            return Err("spikes/mls/Cargo.lock ends inside a list".to_owned());
        }
        if !format_version {
            return Err(
                "spikes/mls/Cargo.lock has no `version = 3` or `version = 4` line".to_owned(),
            );
        }
        if let Some(entry) = current {
            packages.push(entry.finish()?);
        }
        Ok(packages)
    }

    /// The fields of one `[[package]]` entry while [`lockfile_packages`] reads it.
    #[derive(Default)]
    struct LockfileEntry<'a> {
        /// The line of its `[[package]]`.
        line: usize,
        name: Option<&'a str>,
        version: Option<&'a str>,
        source: Option<&'a str>,
        checksum: Option<&'a str>,
        dependencies: bool,
    }

    impl<'a> LockfileEntry<'a> {
        /// Its name and its version, or an error if it lacks either.
        fn finish(self) -> Result<(&'a str, &'a str), String> {
            match (self.name, self.version) {
                (Some(name), Some(version)) => Ok((name, version)),
                _ => Err(format!(
                    "line {} of spikes/mls/Cargo.lock starts a [[package]] without a name or a version",
                    self.line
                )),
            }
        }
    }

    /// The contents of a string as Cargo writes it (`"…"`, printable ASCII without `"` or a backslash), or `None` for anything else.
    fn cargo_string(value: &str) -> Option<&str> {
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        if inner.contains(['"', '\\']) {
            return None;
        }
        Some(inner)
    }

    /// The spike has no exception for RUSTSEC-2026-0620 any more: every curve25519-dalek in its lockfile must be a fixed version.
    #[test]
    fn the_spikes_curve25519_dalek_is_fixed() {
        assert_eq!(check_curve25519_dalek(SPIKE_LOCKFILE), Ok(()));
    }

    /// The spike's lockfile with its curve25519-dalek 5.1.0 replaced by other versions: the affected ones, 4.1.3 among them, and an unreadable one fail the check, the fixed ones pass.
    #[test]
    fn refuses_an_affected_curve25519_dalek() {
        let fixed = "name = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        let with = |version: &str| {
            edited(
                SPIKE_LOCKFILE,
                fixed,
                &format!("name = \"curve25519-dalek\"\nversion = \"{version}\"\n"),
            )
        };
        for version in [
            "4.1.3",
            "5.0.0",
            "5.1.0-rc.1",
            "4.1.2",
            "4.2.0",
            "1.1.0",
            "5.x",
            "5.1",
        ] {
            assert!(
                check_curve25519_dalek(&with(version)).is_err(),
                "curve25519-dalek {version} in the spike's lockfile passed the check"
            );
        }
        for version in ["5.1.1", "5.2.0-rc.1", "6.0.0"] {
            assert_eq!(check_curve25519_dalek(&with(version)), Ok(()));
        }
    }

    /// The spike's lockfile with Windows line endings, in the whole file or only on the line that starts the entry of its curve25519-dalek 5, which the check of the first review would have read as part of the entry before it: with 5.0.0 both fail the check, and the whole file with Windows line endings and its own versions passes.
    #[test]
    fn refuses_an_affected_curve25519_dalek_behind_windows_line_endings() {
        let fixed = "[[package]]\nname = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        let windows = |text: &str| text.replace('\n', "\r\n");
        let affected = edited(
            SPIKE_LOCKFILE,
            fixed,
            "[[package]]\nname = \"curve25519-dalek\"\nversion = \"5.0.0\"\n",
        );
        assert!(check_curve25519_dalek(&windows(&affected)).is_err());
        let one_line = edited(
            SPIKE_LOCKFILE,
            fixed,
            "[[package]]\r\nname = \"curve25519-dalek\"\nversion = \"5.0.0\"\n",
        );
        assert!(check_curve25519_dalek(&one_line).is_err());
        assert_eq!(check_curve25519_dalek(&windows(SPIKE_LOCKFILE)), Ok(()));
    }

    /// Other spellings of a table header in front of the entry of the spike's curve25519-dalek 5, which would let an entry go unread: each is refused as a line outside Cargo's layout.
    #[test]
    fn refuses_a_table_header_other_than_exactly_package() {
        let fixed = "[[package]]\nname = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        for header in [
            "[[package]] ",
            " [[package]]",
            "[[ package ]]",
            "[[package]] # x",
            "[metadata]",
        ] {
            let lockfile = edited(
                SPIKE_LOCKFILE,
                fixed,
                &format!("{header}\nname = \"curve25519-dalek\"\nversion = \"5.0.0\"\n"),
            );
            let error = check_curve25519_dalek(&lockfile).unwrap_err();
            assert!(
                error.contains("is not part of the layout Cargo writes"),
                "the header {header:?} was refused for another reason: {error}"
            );
        }
    }

    /// Four spellings of a name that Cargo does not write but reads as TOML, each given to the entry of the spike's curve25519-dalek 5 together with 5.0.0, an affected version: a literal string, a comment after the value, an escape of the hyphen, and a quoted key. Cargo builds such a file with `--locked`, and a check that skipped lines it does not understand would miss the entry; each is refused as a line outside Cargo's layout, without relying on any other check that reads the file.
    #[test]
    fn refuses_a_curve25519_dalek_spelled_as_cargo_does_not_write() {
        let fixed = "name = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        let backslash = '\\';
        for name in [
            "name = 'curve25519-dalek'".to_owned(),
            "name = \"curve25519-dalek\" # x".to_owned(),
            format!("name = \"curve25519{backslash}u002ddalek\""),
            "\"name\" = \"curve25519-dalek\"".to_owned(),
        ] {
            let lockfile = edited(
                SPIKE_LOCKFILE,
                fixed,
                &format!("{name}\nversion = \"5.0.0\"\n"),
            );
            let error = check_curve25519_dalek(&lockfile).unwrap_err();
            assert!(
                error.contains("is not part of the layout Cargo writes"),
                "the name line {name:?} was refused for another reason: {error}"
            );
        }
    }

    /// The entry of the spike's curve25519-dalek 5 with two names, two versions, no version or no name, with 5.0.0 where it has a version: Cargo writes none of these, and the check could not be sure which name and version count, so each is refused.
    #[test]
    fn refuses_an_entry_without_exactly_one_name_and_one_version() {
        let fixed = "name = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        for (entry, problem) in [
            (
                "name = \"curve25519-dalek\"\nname = \"curve25519-dalek\"\nversion = \"5.0.0\"\n",
                "`name` appears twice",
            ),
            (
                "name = \"curve25519-dalek\"\nversion = \"5.1.0\"\nversion = \"5.0.0\"\n",
                "`version` appears twice",
            ),
            (
                "name = \"curve25519-dalek\"\n",
                "without a name or a version",
            ),
            ("version = \"5.0.0\"\n", "without a name or a version"),
        ] {
            let error = check_curve25519_dalek(&edited(SPIKE_LOCKFILE, fixed, entry)).unwrap_err();
            assert!(
                error.contains(problem),
                "the entry {entry:?} was refused for another reason: {error}"
            );
        }
    }

    /// curve25519-dalek 4.1.3, for which the spike had its exception until December 2026, back in the lockfile as an entry of its own next to the fixed 5.1.0, as it was then: refused, because the exception is gone.
    #[test]
    fn refuses_curve25519_dalek_4_1_3_back_next_to_a_fixed_one() {
        let fixed = "[[package]]\nname = \"curve25519-dalek\"\nversion = \"5.1.0\"\n";
        let lockfile = edited(
            SPIKE_LOCKFILE,
            fixed,
            &format!(
                "[[package]]\nname = \"curve25519-dalek\"\nversion = \"4.1.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n{fixed}"
            ),
        );
        let error = check_curve25519_dalek(&lockfile).unwrap_err();
        assert!(
            error.contains("curve25519-dalek 4.1.3, which RUSTSEC-2026-0620 affects"),
            "{error}"
        );
    }

    /// Without any curve25519-dalek the check fails: it would then have nothing left to guard, or it would have misread the file.
    #[test]
    fn refuses_a_spike_lockfile_without_any_curve25519_dalek() {
        let without_any = SPIKE_LOCKFILE.replace(
            "name = \"curve25519-dalek\"\n",
            "name = \"curve25519-dalek-renamed\"\n",
        );
        assert_ne!(without_any, SPIKE_LOCKFILE);
        let error = check_curve25519_dalek(&without_any).unwrap_err();
        assert!(error.contains("no curve25519-dalek at all"), "{error}");
    }

    /// `text` with the first occurrence of `from` replaced by `to`; fails if `from` does not occur, so that no negative case passes because its edit missed.
    fn edited(text: &str, from: &str, to: &str) -> String {
        assert!(
            text.contains(from),
            "the edit's text {from:?} is not in the file"
        );
        text.replacen(from, to, 1)
    }

    /// A made-up list of advisory exceptions for the spike, for the tests below that check how `check_spike_policy` reads exception lines: the spike has none today (`SPIKE_ADVISORIES` is empty), so without a made-up list no test would reach that part of the check, and a future exception would be the first input it ever saw. Neither ID is a real advisory: an advisory's ID carries the year it was published in, and none has the year 0000.
    const MADE_UP_ADVISORIES: [&str; 2] = ["RUSTSEC-0000-0001", "RUSTSEC-0000-0002"];

    /// The lines of the made-up exceptions, in the order of `MADE_UP_ADVISORIES` and in the form that `check_spike_policy` requires, each with its line break.
    const MADE_UP_LINES: [&str; 2] = [
        "  { id = \"RUSTSEC-0000-0001\", reason = \"made up for the tests\" },\n",
        "  { id = \"RUSTSEC-0000-0002\", reason = \"made up for the tests\" },\n",
    ];

    /// A policy of the spike for the tests below: the text of its `deny.toml`, and the advisories whose lines `check_spike_policy` expects it to add to the server's.
    struct Spike {
        policy: String,
        advisories: &'static [&'static str],
    }

    impl Spike {
        /// The spike as checked out: `spikes/mls/deny.toml`, with `SPIKE_ADVISORIES` (none today).
        fn real() -> Self {
            Self {
                policy: SPIKE_POLICY.to_owned(),
                advisories: &SPIKE_ADVISORIES,
            }
        }

        /// A made-up spike with the exceptions of `MADE_UP_ADVISORIES`: the server's policy with `MADE_UP_LINES` added inside its `ignore` list, as the spike's file was until December 2026 with its two real exceptions (bayan-server at 7fe83c2).
        fn made_up() -> Self {
            Self {
                policy: edited(
                    SERVER_POLICY,
                    "ignore = [\n]\n",
                    &format!("ignore = [\n{}]\n", MADE_UP_LINES.concat()),
                ),
                advisories: &MADE_UP_ADVISORIES,
            }
        }

        /// The real spike and the made-up one, for the broken examples that hold for any list of exceptions.
        fn both() -> [Self; 2] {
            [Self::real(), Self::made_up()]
        }

        /// `check_spike_policy` with `server` as the root file, `policy` as the spike's, and this spike's advisories.
        fn check(&self, server: &str, policy: &str) -> Result<(), String> {
            check_spike_policy(server, policy, self.advisories)
        }

        /// The lines of the exceptions in this spike's policy, in their order there, each with its line break (the comment above the list names advisories too).
        fn exception_lines(&self) -> Vec<&str> {
            self.advisories
                .iter()
                .map(|advisory| {
                    self.policy
                        .split_inclusive('\n')
                        .find(|line| !line.trim_start().starts_with('#') && line.contains(advisory))
                        .unwrap_or_else(|| panic!("the spike's policy has no line for {advisory}"))
                })
                .collect()
        }

        /// The spike's `ignore` list as it stands, from its line `ignore = [` to the line `]` that closes it, with the lines of its exceptions between them: none in the real spike today, so `ignore = [` followed directly by `]`.
        fn list(&self) -> String {
            let list = format!("ignore = [\n{}]\n", self.exception_lines().concat());
            assert!(
                self.policy.contains(&list),
                "the spike's policy has no list {list:?}"
            );
            list
        }

        /// The spike's list with `entry` added as the last line before the `]` that closes it.
        fn list_with(&self, entry: &str) -> String {
            let list = self.list();
            let head = list
                .strip_suffix("]\n")
                .expect("the list ends with the line `]`");
            format!("{head}{entry}]\n")
        }

        /// Asserts that the spike's policy, edited as given, fails the check.
        fn refused(&self, from: &str, to: &str) {
            let policy = edited(&self.policy, from, to);
            assert!(
                self.check(SERVER_POLICY, &policy).is_err(),
                "an edit of the spike's policy from {from:?} to {to:?} passed the check with the advisories {:?}",
                self.advisories
            );
        }
    }

    /// The spike has no advisory exception of its own since December 2026 (`SPIKE_ADVISORIES` is empty), so its policy is the server's, byte for byte. A new exception, which needs the owner's acceptance, changes this test with the list.
    #[test]
    fn the_spike_policy_has_no_advisory_exception() {
        assert!(SPIKE_ADVISORIES.is_empty());
        assert_eq!(SPIKE_POLICY, SERVER_POLICY);
    }

    /// The made-up spike passes the check with its own list of advisories and with no other: with the real spike's list (none), with its first advisory only, or with both in the other order, the check refuses it, and it refuses the real spike's policy with the made-up list. So the check reads the list that it is given, and the broken examples below fail for their edits alone.
    #[test]
    fn the_made_up_spike_passes_with_its_own_list_only() {
        let made_up = Spike::made_up();
        assert_eq!(made_up.check(SERVER_POLICY, &made_up.policy), Ok(()));
        let other_lists: [&[&str]; 3] = [
            &[],
            &["RUSTSEC-0000-0001"],
            &["RUSTSEC-0000-0002", "RUSTSEC-0000-0001"],
        ];
        for advisories in other_lists {
            assert!(
                check_spike_policy(SERVER_POLICY, &made_up.policy, advisories).is_err(),
                "the made-up spike passed the check with the advisories {advisories:?}"
            );
        }
        assert!(check_spike_policy(SERVER_POLICY, SPIKE_POLICY, &MADE_UP_ADVISORIES).is_err());
    }

    /// Exceptions added to the spike's list, each as its last entry: the two that the spike had until December 2026, another as a table and as a bare string, one whose ID is written with a TOML escape (which TOML, and so cargo-deny, reads as RUSTSEC-2026-0387), and one whose reason ends its string to add further keys. Each is refused, in the real spike's list and in the made-up one.
    #[test]
    fn refuses_an_exception_in_the_spikes_list() {
        let entries = [
            "  { id = \"RUSTSEC-2026-0387\", reason = \"crypto-bigint 0.5.5\" },\n",
            "  { id = \"RUSTSEC-2026-0620\", reason = \"curve25519-dalek 4.1.3\" },\n",
            "  { id = \"RUSTSEC-2026-9999\", reason = \"another\" },\n",
            "  \"RUSTSEC-2026-9999\",\n",
            concat!(
                r#"  { id = "RUSTSEC-2026-\u0030387", reason = "escaped" },"#,
                "\n"
            ),
            "  { id = \"RUSTSEC-2026-9999\", reason = \"a\", db-urls = [\"x\"], note = \"b\" },\n",
        ];
        for spike in Spike::both() {
            for entry in entries {
                spike.refused(&spike.list(), &spike.list_with(entry));
            }
        }
    }

    #[test]
    fn refuses_the_list_closed_differently() {
        for spike in Spike::both() {
            let list = spike.list();
            let head = list
                .strip_suffix("]\n")
                .expect("the list ends with the line `]`");
            // A trailing space after `]`, then a key before a later `]`, as the security review found.
            spike.refused(
                &list,
                &format!("{head}] \ndb-urls = [\"https://example.invalid/advisory-db\"\n]\n"),
            );
            // An exception on the line that closes the list.
            spike.refused(&list, &format!("{head}  \"RUSTSEC-2026-9999\" ]\n"));
            // The whole list on one line, with an exception.
            spike.refused(&list, "ignore = [\"RUSTSEC-2026-9999\"]\n");
            // The list closed on the last exception's own line, where the spike has an exception.
            let lines = spike.exception_lines();
            if let Some(line) = lines.last() {
                spike.refused(&format!("{line}]\n"), &line.replace(" },\n", " } ]\n"));
            }
        }
    }

    #[test]
    fn refuses_an_exception_outside_the_ignore_list() {
        let exception = "  { id = \"RUSTSEC-2026-9999\", reason = \"another\" },\n";
        for spike in Spike::both() {
            // Above the list, in [advisories].
            spike.refused("ignore = [\n", &format!("{exception}ignore = [\n"));
            // After the list.
            let list = spike.list();
            spike.refused(&list, &format!("{list}{exception}"));
            // One of the spike's own exceptions moved above the list: a line that the spike's file adds is then outside it.
            for line in spike.exception_lines() {
                let moved = edited(&spike.policy, line, "");
                let moved = edited(&moved, "ignore = [\n", &format!("{line}ignore = [\n"));
                assert!(
                    spike.check(SERVER_POLICY, &moved).is_err(),
                    "the exception {line:?}, moved above the list, passed the check"
                );
            }
        }
    }

    /// An entry in the server's own list, added to both files so that the spike's file is still the root's plus its lines: each is refused, and for that reason, however the entry writes its ID, with the real spike's list and with the made-up one.
    #[test]
    fn refuses_any_entry_in_the_servers_own_list() {
        for spike in Spike::both() {
            let mut entries = vec![
                // RUSTSEC-2026-0387 with a TOML Unicode escape for the first 0 of 0387, which TOML, and so cargo-deny, reads as the same ID.
                concat!(
                    r#"  { id = "RUSTSEC-2026-\u0030387", reason = "escaped" },"#,
                    "\n"
                ),
                // Another advisory, as a bare string and as a table.
                "  \"RUSTSEC-2026-9999\",\n",
                "  { id = \"RUSTSEC-2026-9999\", reason = \"another\" },\n",
                // The two exceptions that the spike had until December 2026.
                "  { id = \"RUSTSEC-2026-0387\", reason = \"crypto-bigint 0.5.5\" },\n",
                "  { id = \"RUSTSEC-2026-0620\", reason = \"curve25519-dalek 4.1.3\" },\n",
            ];
            // The spike's own exceptions, if it has any, in the server's list too.
            entries.extend(spike.exception_lines());
            for entry in entries {
                let server = edited(
                    SERVER_POLICY,
                    "ignore = [\n",
                    &format!("ignore = [\n{entry}"),
                );
                let policy = edited(
                    &spike.policy,
                    "ignore = [\n",
                    &format!("ignore = [\n{entry}"),
                );
                let Err(error) = spike.check(&server, &policy) else {
                    panic!("an entry {entry:?} in both lists passed the check");
                };
                assert!(
                    error.contains("is not empty"),
                    "an entry {entry:?} in both lists was refused for another reason: {error}"
                );
            }
        }
    }

    #[test]
    fn refuses_an_added_key_in_advisories_or_anywhere_else() {
        for spike in Spike::both() {
            spike.refused(
                "unsound = \"all\"\n",
                "unsound = \"all\"\ndb-urls = [\"https://example.invalid/advisory-db\"]\n",
            );
            spike.refused(
                "[licenses]\n",
                "[licenses]\nexceptions = [{ crate = \"x\", allow = [\"GPL-3.0\"] }]\n",
            );
            spike.refused("[bans]\n", "[bans]\nskip = [\"cc\"]\n");
        }
    }

    /// The third review's construct, in both files so that the spike's file is still the root's plus its lines: under `[advisories]`, a `db-path` written as a multi-line literal string whose text is a fake empty list, followed by a real one-line list that ignores RUSTSEC-2026-0387, the first of the spike's two former exceptions. cargo-deny 0.21.0 accepts such a file and honours the real list; the check refuses it, and for that reason, with the real spike's list and with the made-up one.
    #[test]
    fn refuses_a_multi_line_string_that_hides_a_fake_list() {
        for spike in Spike::both() {
            let lines = spike.exception_lines().concat();
            let real = "ignore = [\"RUSTSEC-2026-0387\"]\n";
            let server = edited(
                SERVER_POLICY,
                "ignore = [\n]\n",
                &format!("db-path = '''\nignore = [\n]\n'''\n{real}"),
            );
            let policy = edited(
                &spike.policy,
                &format!("ignore = [\n{lines}]\n"),
                &format!("db-path = '''\nignore = [\n{lines}]\n'''\n{real}"),
            );
            let Err(error) = spike.check(&server, &policy) else {
                panic!("a multi-line string that hides a fake list passed the check");
            };
            assert!(
                error.contains("multi-line strings"),
                "the multi-line string was refused for another reason: {error}"
            );
        }
    }

    #[test]
    fn refuses_a_rule_changed_in_one_file_only() {
        for spike in Spike::both() {
            spike.refused(
                "multiple-versions = \"warn\"\n",
                "multiple-versions = \"allow\"\n",
            );
            let server = edited(
                SERVER_POLICY,
                "multiple-versions = \"warn\"\n",
                "multiple-versions = \"deny\"\n",
            );
            assert!(spike.check(&server, &spike.policy).is_err());
        }
    }

    // The broken examples below edit the made-up spike's exception lines, as main's tests edited the spike's two real exceptions until December 2026 (bayan-server at 7fe83c2): they reach the check of each exception line, which the real spike, with no exception, cannot reach.

    #[test]
    fn refuses_a_further_exception_as_a_bare_string() {
        let spike = Spike::made_up();
        for line in spike.exception_lines() {
            // On a line of its own, and on an exception's own line; cargo-deny applies both.
            spike.refused(line, &format!("{line}  \"RUSTSEC-2026-9999\",\n"));
            spike.refused(line, &line.replace(" },\n", " }, \"RUSTSEC-2026-9999\",\n"));
        }
    }

    #[test]
    fn refuses_a_further_table_on_an_exceptions_line() {
        let spike = Spike::made_up();
        for line in spike.exception_lines() {
            spike.refused(
                line,
                &line.replace(
                    " },\n",
                    " }, { id = \"RUSTSEC-2026-9999\", reason = \"another\" },\n",
                ),
            );
        }
    }

    #[test]
    fn refuses_a_missing_exception_or_another_order() {
        let spike = Spike::made_up();
        let lines = spike.exception_lines();
        for line in &lines {
            spike.refused(line, "");
        }
        let all = lines.concat();
        let reversed: String = lines.iter().rev().copied().collect();
        assert_ne!(
            all, reversed,
            "the made-up spike has at least two exceptions"
        );
        spike.refused(&all, &reversed);
    }

    #[test]
    fn refuses_a_reason_that_could_end_its_string_or_escape() {
        let spike = Spike::made_up();
        for line in spike.exception_lines() {
            spike.refused(
                line,
                &line.replace(
                    "reason = \"",
                    "reason = \"a\", db-urls = [\"x\"], note = \"",
                ),
            );
            spike.refused(line, &line.replace("reason = \"", "reason = \"a \\u0022 "));
        }
    }

    /// An exception with an empty reason: the one form of an exception line that the broken examples of 7fe83c2 did not try.
    #[test]
    fn refuses_an_exception_without_a_reason() {
        let spike = Spike::made_up();
        for line in spike.exception_lines() {
            let without = line.replace("reason = \"made up for the tests\"", "reason = \"\"");
            assert_ne!(
                without, line,
                "the edit did not empty the reason of {line:?}"
            );
            spike.refused(line, &without);
        }
    }
}
