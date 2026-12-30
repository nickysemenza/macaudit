use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::discover::ManagerEnv;
use super::pins::{pin_matches, rust_spec_matches, PIN_SOURCES};
use super::*;
use crate::config::{Config, DeleteMode, Paths};
use crate::model::{Finding, FindingId, ScanEvent, ScannerId, Severity};
use crate::runner::MockCommandRunner;
use crate::scan::shell_probe::{ProbeMode, ShellProbe, ShellProbes};
use crate::scan::{ScanCtx, Scanner};

fn probe(shell: &str, mode: ProbeMode, dirs: Vec<PathBuf>) -> ShellProbe {
    ShellProbe {
        shell: shell.into(),
        program: format!("/bin/{shell}").into(),
        mode,
        path: Some(dirs),
        error: None,
    }
}

fn failed_probe(shell: &str, mode: ProbeMode) -> ShellProbe {
    ShellProbe {
        shell: shell.into(),
        program: format!("/bin/{shell}").into(),
        mode,
        path: None,
        error: Some("timed out".into()),
    }
}

fn complete_empty_probes(tmp: &Path) -> ShellProbes {
    let empty_bin = tmp.join("_empty_bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    ShellProbes {
        probes: vec![
            probe("zsh", ProbeMode::Terminal, vec![empty_bin.clone()]),
            probe("zsh", ProbeMode::Command, vec![empty_bin]),
        ],
    }
}

fn ctx_with(
    tmp: &tempfile::TempDir,
    runner: MockCommandRunner,
    probes: ShellProbes,
) -> (ScanCtx, tokio::sync::mpsc::Receiver<ScanEvent>) {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(tmp.path().join("homebrew").display().to_string());
    let paths = Paths::from_home(tmp.path());
    paths.shell_probes.set(Arc::new(probes)).unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg),
        paths: Arc::new(paths),
        runner: Arc::new(runner),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    (ctx, rx)
}

async fn drain(rx: &mut tokio::sync::mpsc::Receiver<ScanEvent>) -> Vec<Finding> {
    let mut out = Vec::new();
    while let Some(ev) = rx.recv().await {
        if let ScanEvent::Finding { finding, .. } = ev {
            out.push(*finding);
        }
    }
    out
}

fn mk_exe(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn no_runtimes_finding_has_remedies_or_adds_to_reclaimable_totals() {
    let tmp = tempfile::tempdir().unwrap();
    // Unused copy (no shell picks it, no project pins it)
    let nvm_v18 = tmp.path().join(".nvm/versions/node/v18.19.0");
    mk_exe(&nvm_v18.join("bin/node"));
    // Second copy in another manager, picked by zsh -> produces a cross-manager duplicate
    let fnm_v20 = tmp.path().join(".fnm/node-versions/v20.11.0");
    mk_exe(&fnm_v20.join("installation/bin/node"));

    let probes = ShellProbes {
        probes: vec![
            probe(
                "zsh",
                ProbeMode::Terminal,
                vec![fnm_v20.join("installation/bin")],
            ),
            probe(
                "zsh",
                ProbeMode::Command,
                vec![fnm_v20.join("installation/bin")],
            ),
        ],
    };

    let (ctx, mut rx) = ctx_with(&tmp, MockCommandRunner::new(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 3, "expected 2 copies + 1 duplicate");
    assert!(
        findings.iter().any(|f| f.title == "nvm node v18.19.0"
            && f.detail.contains("No use found")
            && !f.detail.contains("uninstall")),
        "unused copy must say 'No use found' without suggesting removal: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.title == "Multiple copies of node" && f.severity == Severity::Attention),
        "duplicate finding must be present: {findings:?}"
    );
    for f in &findings {
        assert!(
            f.remedies.is_empty(),
            "Runtimes finding must never carry a remedy: {f:?}"
        );
        assert_ne!(
            f.severity,
            Severity::Reclaimable,
            "Runtimes finding must never be Severity::Reclaimable: {f:?}"
        );
    }

    // Reclaimable totals and bulk selection in TUI + JSON dry-run must stay 0.
    #[cfg(feature = "tui")]
    {
        let mut app = crate::ui::testutil::app_with_gen(1);
        for f in &findings {
            app.apply(ScanEvent::Finding {
                scanner: ScannerId::Runtimes,
                gen: 1,
                finding: Box::new(f.clone()),
            });
        }
        assert_eq!(app.section_reclaimable(ScannerId::Runtimes), 0);
        let runtimes_idx = ScannerId::ALL
            .iter()
            .position(|s| *s == ScannerId::Runtimes)
            .unwrap();
        app.select_section(runtimes_idx);
        app.handle(crate::ui::keys::Action::Char(' '));
        assert_eq!(app.marked_total(), (0, 0));
    }

    let by_id: BTreeMap<FindingId, Finding> = findings.into_iter().map(|f| (f.id, f)).collect();
    let json = crate::output::dry_run_json(&by_id, DeleteMode::Trash, &[]).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["reclaimable_bytes"], 0);
    assert_eq!(parsed["actions"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn mise_aliases_yield_one_version_and_direct_latest_picks_only_linked_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let installs = tmp.path().join(".local/share/mise/installs/bun");
    let v12 = installs.join("1.2.0");
    let v15 = installs.join("1.5.0");
    mk_exe(&v12.join("bin/bun"));
    mk_exe(&v15.join("bin/bun"));
    symlink(&v15, installs.join("1")).unwrap();
    symlink(&v15, installs.join("latest")).unwrap();

    let probes = ShellProbes {
        probes: vec![
            probe(
                "fish",
                ProbeMode::Terminal,
                vec![installs.join("latest/bin")],
            ),
            probe("zsh", ProbeMode::Terminal, vec![tmp.path().join("_empty")]),
        ],
    };

    let (ctx, mut rx) = ctx_with(&tmp, MockCommandRunner::new(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 2, "aliases must not emit duplicate rows");
    let f15 = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.5.0"))
        .unwrap();
    assert_eq!(f15.meta_strs("aliases"), vec!["1", "latest"]);
    assert_eq!(f15.meta_strs("picked_by"), vec!["fish (terminal)"]);
    assert!(f15.size_bytes.is_some());

    let f12 = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.2.0"))
        .unwrap();
    assert!(f12.meta_strs("picked_by").is_empty());
    assert!(f12.detail.contains("No use found"));
}

#[tokio::test]
async fn standalone_bun_discovers_owned_binary_and_ignores_external_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let bun_bin = tmp.path().join(".bun/bin");
    mk_exe(&bun_bin.join("bun"));
    mk_exe(&bun_bin.join("bunx"));

    let (ctx, mut rx) = ctx_with(
        &tmp,
        MockCommandRunner::new(),
        complete_empty_probes(tmp.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().any(|f| f.title == "standalone bun unknown"));
    assert!(findings
        .iter()
        .any(|f| f.title == "standalone bunx unknown"));

    // Symlink pointing outside ~/.bun (e.g. to a mise shim) is NOT a standalone copy.
    let tmp2 = tempfile::tempdir().unwrap();
    let mise_shim = tmp2.path().join(".local/share/mise/shims/bun");
    mk_exe(&mise_shim);
    std::fs::create_dir_all(tmp2.path().join(".bun/bin")).unwrap();
    symlink(&mise_shim, tmp2.path().join(".bun/bin/bun")).unwrap();
    let (ctx, mut rx) = ctx_with(
        &tmp2,
        MockCommandRunner::new(),
        complete_empty_probes(tmp2.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert!(findings.is_empty(), "external symlink must not be listed");
}

#[tokio::test]
async fn rejects_unrelated_dirs_and_external_bin_symlinks() {
    let tmp = tempfile::tempdir().unwrap();

    // Symlinked versions dir pointing to unrelated Documents folder
    let unrelated = tmp.path().join("unrelated");
    std::fs::create_dir_all(unrelated.join("Documents")).unwrap();
    std::fs::write(unrelated.join("Documents/notes.txt"), "hello\n").unwrap();
    std::fs::create_dir_all(tmp.path().join(".nvm/versions")).unwrap();
    symlink(&unrelated, tmp.path().join(".nvm/versions/node")).unwrap();

    // Non-version folder under ~/.pyenv/versions
    std::fs::create_dir_all(tmp.path().join(".pyenv/versions/notes")).unwrap();

    // Valid version name whose bin/node symlinks outside the version root
    let outside = tmp.path().join("outside/node");
    mk_exe(&outside);
    let escaped = tmp.path().join(".nvm/versions/node_other/v20.0.0");
    std::fs::create_dir_all(escaped.join("bin")).unwrap();
    symlink(&outside, escaped.join("bin/node")).unwrap();

    // Valid version name under ~/.fnm/node-versions with real binary
    let fnm_v20 = tmp.path().join(".fnm/node-versions/v20.11.0");
    mk_exe(&fnm_v20.join("installation/bin/node"));

    let (ctx, mut rx) = ctx_with(
        &tmp,
        MockCommandRunner::new(),
        complete_empty_probes(tmp.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(
        findings.len(),
        1,
        "only real fnm install should be listed: {findings:?}"
    );
    assert_eq!(findings[0].meta_str("manager"), Some("fnm"));
    assert_eq!(findings[0].meta_str("version"), Some("v20.11.0"));
}

#[tokio::test]
async fn custom_env_roots_discover_copies_and_reject_unrelated_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let alt_mise = home.join("alt-mise/installs");
    mk_exe(&alt_mise.join("node/22.1.0/bin/node"));
    std::fs::create_dir_all(alt_mise.join("node/random-folder")).unwrap();

    let alt_rustup = home.join("alt-rustup");
    mk_exe(&alt_rustup.join("toolchains/1.80.0-aarch64-apple-darwin/bin/rustc"));

    let env = ManagerEnv {
        mise_installs_dir: Some(alt_mise),
        rustup_home: Some(alt_rustup),
        rustup_toolchain: Some("1.80.0".into()),
        ..Default::default()
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let mock = MockCommandRunner::new().on(
        "rustup",
        &["toolchain", "list"],
        "1.80.0-aarch64-apple-darwin\n",
    );
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg),
        paths: Arc::new(paths),
        runner: Arc::new(mock),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };

    RuntimesScanner::default()
        .with_env(env)
        .scan(ctx)
        .await
        .unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings
        .iter()
        .any(|f| f.meta_str("manager") == Some("mise") && f.meta_str("version") == Some("22.1.0")));
    let rust = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("rustup"))
        .unwrap();
    assert_eq!(
        rust.meta.get("is_active").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(rust.detail.contains("active rustup toolchain"));
}

#[tokio::test]
async fn homebrew_uv_rustup_and_shims_are_discovered_with_honest_status() {
    let tmp = tempfile::tempdir().unwrap();
    // Homebrew python + opt alias
    let brew_py = tmp.path().join("homebrew/Cellar/python@3.14/3.14.2");
    mk_exe(&brew_py.join("bin/python3"));
    std::fs::create_dir_all(tmp.path().join("homebrew/opt")).unwrap();
    symlink(&brew_py, tmp.path().join("homebrew/opt/python@3.14")).unwrap();

    // uv python
    let uv_py = tmp
        .path()
        .join(".local/share/uv/python/cpython-3.13.18-macos-aarch64-none");
    mk_exe(&uv_py.join("bin/python3.13"));

    // pyenv + shim
    let pyenv_v = tmp.path().join(".pyenv/versions/3.12.7");
    mk_exe(&pyenv_v.join("bin/python3"));
    let pyenv_shims = tmp.path().join(".pyenv/shims");
    mk_exe(&pyenv_shims.join("python3"));

    // rustup default + overridden toolchain
    mk_exe(
        &tmp.path()
            .join(".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc"),
    );
    mk_exe(
        &tmp.path()
            .join(".rustup/toolchains/nightly-2025-11-01-aarch64-apple-darwin/bin/rustc"),
    );
    std::fs::write(
        tmp.path().join(".rustup/settings.toml"),
        "default_toolchain = \"stable-aarch64-apple-darwin\"\n[overrides]\n\"/workspace/app\" = \"nightly-2025-11-01\"\n",
    )
    .unwrap();

    let mock = MockCommandRunner::new().on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (active, default)\nnightly-2025-11-01-aarch64-apple-darwin\n",
    );
    let probes = ShellProbes {
        probes: vec![
            probe("zsh", ProbeMode::Terminal, vec![pyenv_shims]),
            failed_probe("fish", ProbeMode::Terminal),
        ],
    };

    let (ctx, mut rx) = ctx_with(&tmp, mock, probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let pyenv = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("pyenv"))
        .unwrap();
    assert!(pyenv
        .detail
        .contains("zsh (terminal) may pick it through the pyenv shim"));
    assert!(pyenv
        .detail
        .contains("not checked: shell PATH probes incomplete"));

    let uv = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("uv"))
        .unwrap();
    assert_eq!(uv.meta_str("version"), Some("3.13.18"));
    assert!(uv.detail.contains("No use found"));

    let dup = findings
        .iter()
        .find(|f| f.title == "Multiple copies of python")
        .expect("homebrew + uv + pyenv should trigger duplicate finding");
    assert_eq!(dup.severity, Severity::Attention);
    assert!(dup.detail.contains("homebrew"));
    assert!(dup.detail.contains("uv"));
    assert!(dup.detail.contains("pyenv"));

    let nightly = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("nightly-2025-11-01-aarch64-apple-darwin"))
        .unwrap();
    assert!(nightly
        .detail
        .contains("rustup override (/workspace/app (nightly-2025-11-01))"));
}

#[tokio::test]
async fn manager_defaults_report_on_matching_copy() {
    let tmp = tempfile::tempdir().unwrap();
    mk_exe(&tmp.path().join(".nvm/versions/node/v20.11.0/bin/node"));
    std::fs::create_dir_all(tmp.path().join(".nvm/alias")).unwrap();
    std::fs::write(tmp.path().join(".nvm/alias/default"), "lts-iron\n").unwrap();
    std::fs::write(tmp.path().join(".nvm/alias/lts-iron"), "v20.11.0\n").unwrap();

    mk_exe(&tmp.path().join(".pyenv/versions/3.12.4/bin/python3"));
    std::fs::write(tmp.path().join(".pyenv/version"), "3.12.4\n").unwrap();
    // The same version from another manager is not pyenv's default.
    mk_exe(
        &tmp.path()
            .join(".local/share/uv/python/cpython-3.12.4-macos-aarch64-none/bin/python3"),
    );
    // A plain tool from mise is not a language runtime.
    mk_exe(
        &tmp.path()
            .join(".local/share/mise/installs/ripgrep/14.1.0/bin/rg"),
    );

    let (ctx, mut rx) = ctx_with(
        &tmp,
        MockCommandRunner::new(),
        complete_empty_probes(tmp.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert!(!findings.iter().any(|f| f.title.contains("ripgrep")));
    let uv = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("uv"))
        .unwrap();
    assert!(!uv.detail.contains("default"), "{}", uv.detail);

    let node = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .unwrap();
    assert!(
        node.detail.contains("manager default (v20.11.0)"),
        "{}",
        node.detail
    );

    let py = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("pyenv"))
        .unwrap();
    assert!(
        py.detail.contains("manager default (3.12.4)"),
        "{}",
        py.detail
    );
}

#[tokio::test]
async fn no_managers_present_emits_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (ctx, mut rx) = ctx_with(
        &tmp,
        MockCommandRunner::new(),
        complete_empty_probes(tmp.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    assert!(drain(&mut rx).await.is_empty());
}

#[test]
fn pin_and_rust_channel_matching() {
    assert!(pin_matches("node", "v20.11.0", &[], "20"));
    assert!(pin_matches("node", "v20.11.0", &[], "^20.0.0"));
    assert!(!pin_matches("node", "v20.11.0", &[], "22"));
    assert!(pin_matches("python", "3.12.4", &[], "3.12"));
    assert!(pin_matches("go", "1.22.5", &[], "go1.22"));
    assert!(pin_matches("ruby", "3.3.1", &[], "ruby-3.3.1"));
    assert!(pin_matches("bun", "1.5.0", &["latest".into()], "latest"));
    assert!(!pin_matches("bun", "1.2.0", &[], "latest"));

    assert!(rust_spec_matches("stable-aarch64-apple-darwin", "stable"));
    assert!(rust_spec_matches("1.80.0-aarch64-apple-darwin", "1.80"));
    assert!(rust_spec_matches(
        "nightly-2025-11-01-aarch64-apple-darwin",
        "nightly"
    ));
    assert!(!rust_spec_matches(
        "nightly-2025-11-01-aarch64-apple-darwin",
        "nightly-2025-10-01"
    ));
    assert!(!rust_spec_matches("1.80.0-aarch64-apple-darwin", "stable"));
}

#[tokio::test]
async fn every_pin_source_valid_sample_yields_pinned_by_text() {
    struct Sample {
        filename: &'static str,
        content: &'static str,
        setup_runtime: fn(&Path),
        expected_runtime: &'static str,
    }

    fn setup_node(home: &Path) {
        mk_exe(&home.join(".nvm/versions/node/v20.11.0/bin/node"));
    }
    fn setup_python(home: &Path) {
        mk_exe(&home.join(".pyenv/versions/3.12.4/bin/python3"));
    }
    fn setup_ruby(home: &Path) {
        mk_exe(&home.join(".local/share/mise/installs/ruby/3.3.1/bin/ruby"));
    }
    fn setup_bun(home: &Path) {
        mk_exe(&home.join(".local/share/mise/installs/bun/1.2.0/bin/bun"));
    }
    fn setup_go(home: &Path) {
        mk_exe(&home.join(".local/share/mise/installs/go/1.22.5/bin/go"));
    }
    fn setup_java(home: &Path) {
        mk_exe(&home.join(".local/share/mise/installs/java/21.0.2/bin/java"));
    }
    fn setup_rust(home: &Path) {
        mk_exe(&home.join(".rustup/toolchains/1.80.0-aarch64-apple-darwin/bin/rustc"));
    }

    let samples = [
        Sample {
            filename: ".nvmrc",
            content: "20.11\n",
            setup_runtime: setup_node,
            expected_runtime: "node",
        },
        Sample {
            filename: ".node-version",
            content: "20.11.0\n",
            setup_runtime: setup_node,
            expected_runtime: "node",
        },
        Sample {
            filename: ".python-version",
            content: "3.12\n",
            setup_runtime: setup_python,
            expected_runtime: "python",
        },
        Sample {
            filename: ".ruby-version",
            content: "ruby-3.3.1\n",
            setup_runtime: setup_ruby,
            expected_runtime: "ruby",
        },
        Sample {
            filename: ".bun-version",
            content: "1.2.0\n",
            setup_runtime: setup_bun,
            expected_runtime: "bun",
        },
        Sample {
            filename: ".go-version",
            content: "go1.22\n",
            setup_runtime: setup_go,
            expected_runtime: "go",
        },
        Sample {
            filename: ".java-version",
            content: "21.0\n",
            setup_runtime: setup_java,
            expected_runtime: "java",
        },
        Sample {
            filename: ".tool-versions",
            content: "python 3.12.4\n",
            setup_runtime: setup_python,
            expected_runtime: "python",
        },
        Sample {
            filename: "mise.toml",
            content: "[tools]\npython = \"3.12\"\n",
            setup_runtime: setup_python,
            expected_runtime: "python",
        },
        Sample {
            filename: ".mise.toml",
            content: "[tools]\nnode = \"20\"\n",
            setup_runtime: setup_node,
            expected_runtime: "node",
        },
        Sample {
            filename: "mise.local.toml",
            content: "[tools]\nbun = \"1.2\"\n",
            setup_runtime: setup_bun,
            expected_runtime: "bun",
        },
        Sample {
            filename: "rust-toolchain",
            content: "1.80.0\n",
            setup_runtime: setup_rust,
            expected_runtime: "rust",
        },
        Sample {
            filename: "rust-toolchain.toml",
            content: "[toolchain]\nchannel = \"1.80\"\n",
            setup_runtime: setup_rust,
            expected_runtime: "rust",
        },
        Sample {
            filename: "package.json",
            content: r#"{"volta":{"node":"20.11.0"}}"#,
            setup_runtime: setup_node,
            expected_runtime: "node",
        },
    ];

    // Keep the table test in lockstep with `PIN_SOURCES`.
    let table_names: Vec<&str> = PIN_SOURCES.iter().map(|s| s.filename).collect();
    let sample_names: Vec<&str> = samples.iter().map(|s| s.filename).collect();
    assert_eq!(
        sample_names, table_names,
        "every PIN_SOURCES row needs a sample"
    );

    for sample in &samples {
        let tmp = tempfile::tempdir().unwrap();
        (sample.setup_runtime)(tmp.path());
        let project = tmp.path().join("demo-app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join(sample.filename), sample.content).unwrap();

        let mock = MockCommandRunner::new().on(
            "rustup",
            &["toolchain", "list"],
            "1.80.0-aarch64-apple-darwin\n",
        );
        let (ctx, mut rx) = ctx_with(&tmp, mock, complete_empty_probes(tmp.path()));
        RuntimesScanner::default().scan(ctx).await.unwrap();
        let findings = drain(&mut rx).await;

        let f = findings
            .iter()
            .find(|f| f.meta_str("runtime") == Some(sample.expected_runtime))
            .unwrap_or_else(|| panic!("{}: expected runtime finding", sample.filename));
        assert!(
            f.detail.contains("pinned by project demo-app ("),
            "{}: expected 'pinned by project demo-app (...)', got: {}",
            sample.filename,
            f.detail
        );
    }
}
