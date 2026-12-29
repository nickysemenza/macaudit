use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::{Config, Paths};
use crate::model::{Finding, Guard, Remedy, RemedyCommand, ScanEvent, ScannerId, Severity};
use crate::runner::MockCommandRunner;
use crate::scan::shell_probe::{ProbeMode, ShellProbe, ShellProbes};
use crate::scan::usage;
use crate::scan::{ScanCtx, Scanner};

use super::pins::{pin_matches, rust_spec_matches};
use super::RuntimesScanner;

fn ok_lsof_mock() -> MockCommandRunner {
    lsof_mock_with(&["/dev/null"])
}

fn lsof_mock_with(open_paths: &[&str]) -> MockCommandRunner {
    let args = usage::lsof_args(usage::current_uid());
    let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = String::from("p100\nf0\n");
    for p in open_paths {
        out.push('n');
        out.push_str(p);
        out.push('\n');
    }
    MockCommandRunner::new().on("lsof", &args_ref, &out)
}

fn probe(shell: &str, mode: ProbeMode, dirs: Vec<PathBuf>) -> ShellProbe {
    ShellProbe {
        shell: shell.to_string(),
        program: PathBuf::from(format!("/bin/{shell}")),
        mode,
        path: Some(dirs),
        error: None,
    }
}

fn failed_probe(shell: &str, mode: ProbeMode) -> ShellProbe {
    ShellProbe {
        shell: shell.to_string(),
        program: PathBuf::from(format!("/bin/{shell}")),
        mode,
        path: None,
        error: Some("timed out".into()),
    }
}

fn complete_empty_probes(tmp: &Path) -> ShellProbes {
    let empty_bin = tmp.join("empty-bin");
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
    mock: MockCommandRunner,
    probes: ShellProbes,
) -> (ScanCtx, tokio::sync::mpsc::Receiver<ScanEvent>) {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    let mut config = Config::default();
    // Isolate from the host's /opt/homebrew unless a test populates tmp/homebrew.
    config.tools.homebrew_prefix = Some(tmp.path().join("homebrew").display().to_string());
    let paths = Paths::from_home(tmp.path());
    paths
        .shell_probes
        .set(Arc::new(probes))
        .expect("fresh OnceCell");
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(config),
        paths: Arc::new(paths),
        runner: Arc::new(mock),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    (ctx, rx)
}

async fn drain(rx: &mut tokio::sync::mpsc::Receiver<ScanEvent>) -> Vec<Finding> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let ScanEvent::Finding { finding, .. } = ev {
            out.push(*finding);
        }
    }
    out
}

fn mk_version_dir(base: &Path, rel: &str) -> PathBuf {
    let dir = base.join(rel);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("marker"), b"x").unwrap();
    dir
}

fn mk_exe(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn mise_aliases_yield_one_version_with_aliases_meta() {
    let tmp = tempfile::tempdir().unwrap();
    let real = mk_version_dir(tmp.path(), ".local/share/mise/installs/bun/1.5.0");
    mk_exe(&real.join("bin/bun"));
    let bun_dir = tmp.path().join(".local/share/mise/installs/bun");
    std::fs::write(bun_dir.join(".mise.backend.toml"), b"backend = 'aqua'\n").unwrap();
    for alias in ["1", "1.5", "global", "latest"] {
        symlink("./1.5.0", bun_dir.join(alias)).unwrap();
    }

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let bun_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.meta_str("manager") == Some("mise") && f.meta_str("runtime") == Some("bun"))
        .collect();
    assert_eq!(
        bun_findings.len(),
        1,
        "symlink aliases must not produce duplicate versions: {bun_findings:?}"
    );
    let f = bun_findings[0];
    assert_eq!(f.meta_str("version"), Some("1.5.0"));
    assert_eq!(f.meta_strs("aliases"), vec!["1", "1.5", "global", "latest"]);
    assert_eq!(f.severity, Severity::Reclaimable);
    assert!(matches!(
        f.remedies.as_slice(),
        [Remedy {
            command: RemedyCommand::Shell { program, args },
            destructive: true,
            guard: Some(Guard::UnusedRuntime { root, command }),
            ..
        }] if program == "mise"
            && args == &["uninstall", "bun@1.5.0"]
            && root == &real
            && command == "bun"
    ));
}

#[tokio::test]
async fn mise_direct_latest_bin_picks_only_the_linked_version() {
    let tmp = tempfile::tempdir().unwrap();
    let v1 = mk_version_dir(tmp.path(), ".local/share/mise/installs/bun/1.4.0");
    mk_exe(&v1.join("bin/bun"));
    let v2 = mk_version_dir(tmp.path(), ".local/share/mise/installs/bun/1.5.0");
    mk_exe(&v2.join("bin/bun"));
    let bun_dir = tmp.path().join(".local/share/mise/installs/bun");
    symlink("./1.5.0", bun_dir.join("latest")).unwrap();

    let probes = ShellProbes {
        probes: vec![probe(
            "zsh",
            ProbeMode::Terminal,
            vec![bun_dir.join("latest/bin")],
        )],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let f_new = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.5.0"))
        .unwrap();
    assert_eq!(f_new.meta_strs("picked_by"), vec!["zsh (terminal)"]);
    assert!(f_new.remedies.is_empty());
    assert!(f_new
        .meta_str("kept_because")
        .unwrap()
        .contains("zsh (terminal)"));

    let f_old = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.4.0"))
        .unwrap();
    assert!(f_old.meta_strs("picked_by").is_empty());
    assert_eq!(f_old.remedies.len(), 1);
}

#[tokio::test]
async fn standalone_bun_unpicked_gets_guarded_trash_on_file_only_and_separate_bunx() {
    let tmp = tempfile::tempdir().unwrap();
    let bun_bin = tmp.path().join(".bun/bin/bun");
    let bunx_bin = tmp.path().join(".bun/bin/bunx");
    mk_exe(&bun_bin);
    symlink("bun", &bunx_bin).unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 2, "expected bun and bunx: {findings:?}");
    let bun_f = findings
        .iter()
        .find(|f| f.meta_str("command") == Some("bun"))
        .unwrap();
    assert_eq!(bun_f.meta_str("manager"), Some("standalone"));
    assert_eq!(bun_f.meta_str("version"), Some("unknown"));
    assert_eq!(bun_f.path.as_deref(), Some(bun_bin.as_path()));
    assert_eq!(bun_f.severity, Severity::Reclaimable);
    assert!(matches!(
        bun_f.remedies.as_slice(),
        [Remedy {
            command: RemedyCommand::Trash { path },
            destructive: true,
            guard: Some(Guard::UnusedRuntime { root, command }),
            ..
        }] if path == &bun_bin && root == &bun_bin && command == "bun"
    ));

    let bunx_f = findings
        .iter()
        .find(|f| f.meta_str("command") == Some("bunx"))
        .unwrap();
    assert_eq!(bunx_f.path.as_deref(), Some(bunx_bin.as_path()));
    assert!(matches!(
        bunx_f.remedies.as_slice(),
        [Remedy {
            command: RemedyCommand::Trash { path },
            destructive: true,
            guard: Some(Guard::UnusedRuntime { root, command }),
            ..
        }] if path == &bunx_bin && root == &bunx_bin && command == "bunx"
    ));
}

#[tokio::test]
async fn standalone_bun_picked_by_one_shell_gets_no_remedy() {
    let tmp = tempfile::tempdir().unwrap();
    let bun_bin = tmp.path().join(".bun/bin/bun");
    mk_exe(&bun_bin);

    let probes = ShellProbes {
        probes: vec![
            probe("fish", ProbeMode::Terminal, vec![tmp.path().join("other")]),
            probe("zsh", ProbeMode::Command, vec![tmp.path().join(".bun/bin")]),
        ],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.meta_strs("picked_by"), vec!["zsh (command)"]);
    assert_eq!(f.severity, Severity::Info);
    assert!(f.remedies.is_empty());
    assert!(f
        .meta_str("kept_because")
        .unwrap()
        .contains("zsh (command)"));
}

#[tokio::test]
async fn standalone_bun_blocked_by_global_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let bun_bin = tmp.path().join(".bun/bin/bun");
    mk_exe(&bun_bin);
    let global_dir = tmp.path().join(".bun/install/global");
    std::fs::create_dir_all(&global_dir).unwrap();
    std::fs::write(
        global_dir.join("package.json"),
        r#"{"dependencies": {"prettier": "^3.0.0"}}"#,
    )
    .unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 1);
    assert!(findings[0].remedies.is_empty());
    assert!(findings[0]
        .meta_str("kept_because")
        .unwrap()
        .contains("prettier"));
}

#[tokio::test]
async fn bun_bin_symlinks_to_mise_shims_are_not_standalone_bun() {
    let tmp = tempfile::tempdir().unwrap();
    let mise_bin = tmp.path().join("bin/mise");
    mk_exe(&mise_bin);
    let mise_shims = tmp.path().join(".local/share/mise/shims");
    std::fs::create_dir_all(&mise_shims).unwrap();
    symlink(&mise_bin, mise_shims.join("bun")).unwrap();
    symlink(&mise_bin, mise_shims.join("bunx")).unwrap();

    let real = mk_version_dir(tmp.path(), ".local/share/mise/installs/bun/1.5.0");
    mk_exe(&real.join("bin/bun"));

    let bun_bin_dir = tmp.path().join(".bun/bin");
    std::fs::create_dir_all(&bun_bin_dir).unwrap();
    symlink(mise_shims.join("bun"), bun_bin_dir.join("bun")).unwrap();
    symlink(mise_shims.join("bunx"), bun_bin_dir.join("bunx")).unwrap();

    let probes = ShellProbes {
        probes: vec![probe("zsh", ProbeMode::Terminal, vec![bun_bin_dir])],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    // Must emit ONLY mise bun 1.5.0 — no standalone Bun copy, no duplicate
    // conflict finding, and no removal action (shell reaches mise shim via
    // ~/.bun/bin/bun -> ~/.local/share/mise/shims/bun).
    assert_eq!(findings.len(), 1, "unexpected findings: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.meta_str("manager"), Some("mise"));
    assert_eq!(f.meta_str("version"), Some("1.5.0"));
    assert_eq!(f.meta_strs("picked_by"), vec!["zsh (terminal)"]);
    assert!(f.remedies.is_empty());
    assert!(f.meta_str("kept_because").unwrap().contains("mise shim"));
}

#[tokio::test]
async fn incomplete_probe_and_failed_lsof_each_block_removal() {
    let tmp = tempfile::tempdir().unwrap();
    mk_version_dir(tmp.path(), ".nvm/versions/node/v20.5.0");

    // 1. Incomplete probe blocks removal even when lsof succeeds.
    let incomplete_probes = ShellProbes {
        probes: vec![
            probe("zsh", ProbeMode::Terminal, vec![tmp.path().join("empty")]),
            failed_probe("zsh", ProbeMode::Command),
        ],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), incomplete_probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert_eq!(findings.len(), 1);
    assert!(findings[0].remedies.is_empty());
    assert!(findings[0]
        .meta_str("kept_because")
        .unwrap()
        .contains("incomplete"));

    // 2. Failed lsof blocks removal even when probes are complete.
    let args = usage::lsof_args(usage::current_uid());
    let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
    let failing_lsof = MockCommandRunner::new().on_fail("lsof", &args_ref, 1, "denied");
    let (ctx, mut rx) = ctx_with(&tmp, failing_lsof, complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert_eq!(findings.len(), 1);
    assert!(findings[0].remedies.is_empty());
    assert!(findings[0]
        .meta_str("kept_because")
        .unwrap()
        .contains("open files"));
}

#[tokio::test]
async fn open_process_holding_root_blocks_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let node_dir = mk_version_dir(tmp.path(), ".nvm/versions/node/v20.5.0");
    let open_bin = node_dir.join("bin/node");
    mk_exe(&open_bin);
    let open_str = open_bin.display().to_string();

    let (ctx, mut rx) = ctx_with(
        &tmp,
        lsof_mock_with(&[&open_str]),
        complete_empty_probes(tmp.path()),
    );
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    assert_eq!(findings.len(), 1);
    assert!(findings[0].remedies.is_empty());
    assert!(findings[0]
        .meta_str("kept_because")
        .unwrap()
        .contains("running process"));
}

#[tokio::test]
async fn exact_and_partial_pins_block_removal() {
    let tmp = tempfile::tempdir().unwrap();
    mk_version_dir(tmp.path(), ".nvm/versions/node/v18.16.0");
    mk_version_dir(tmp.path(), ".nvm/versions/node/v20.5.0");
    mk_version_dir(tmp.path(), ".nvm/versions/node/v22.4.1");

    let proj_a = tmp.path().join("code/app-a");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::write(proj_a.join(".node-version"), "22\n").unwrap();

    let proj_b = tmp.path().join("code/app-b");
    std::fs::create_dir_all(&proj_b).unwrap();
    std::fs::write(proj_b.join(".mise.toml"), "[tools]\nnode = \"^20\"\n").unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let v22 = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("v22.4.1"))
        .unwrap();
    assert!(v22.remedies.is_empty());
    assert!(v22.meta_str("kept_because").unwrap().contains("app-a"));

    let v20 = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("v20.5.0"))
        .unwrap();
    assert!(v20.remedies.is_empty());
    assert!(v20.meta_str("kept_because").unwrap().contains("app-b"));

    let v18 = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("v18.16.0"))
        .unwrap();
    assert_eq!(v18.remedies.len(), 1);
    assert_eq!(v18.severity, Severity::Reclaimable);

    // Unprovable symbolic pins (`lts/*`, `latest`) block EVERY version.
    let proj_c = tmp.path().join("code/app-c");
    std::fs::create_dir_all(&proj_c).unwrap();
    std::fs::write(proj_c.join(".node-version"), "lts/*\n").unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    for f in &findings {
        assert!(
            f.remedies.is_empty(),
            "lts/* must conservatively pin {}: {f:?}",
            f.title
        );
        assert!(f.meta_str("kept_because").unwrap().contains("app-c"));
    }
}

#[tokio::test]
async fn shim_resolved_command_marks_every_version_of_that_manager_picked() {
    let tmp = tempfile::tempdir().unwrap();
    let mise_bin = tmp.path().join("bin/mise");
    mk_exe(&mise_bin);
    let shims = tmp.path().join(".local/share/mise/shims");
    std::fs::create_dir_all(&shims).unwrap();
    symlink(&mise_bin, shims.join("node")).unwrap();

    mk_version_dir(tmp.path(), ".local/share/mise/installs/node/20.5.0");
    mk_version_dir(tmp.path(), ".local/share/mise/installs/node/22.1.0");

    let probes = ShellProbes {
        probes: vec![probe("fish", ProbeMode::Terminal, vec![shims])],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 2);
    for f in &findings {
        assert_eq!(f.meta_strs("picked_by"), vec!["fish (terminal)"]);
        assert!(f.remedies.is_empty());
        assert!(f.meta_str("kept_because").unwrap().contains("mise shim"));
    }
}

#[tokio::test]
async fn duplicate_runtime_across_managers_names_each_copy_version_and_shells() {
    let tmp = tempfile::tempdir().unwrap();
    let mise_bun = mk_version_dir(tmp.path(), ".local/share/mise/installs/bun/1.5.0");
    mk_exe(&mise_bun.join("bin/bun"));
    let mise_bin = tmp.path().join("bin/mise");
    mk_exe(&mise_bin);
    let shims = tmp.path().join(".local/share/mise/shims");
    std::fs::create_dir_all(&shims).unwrap();
    symlink(&mise_bin, shims.join("bun")).unwrap();

    let standalone_bun = tmp.path().join(".bun/bin/bun");
    mk_exe(&standalone_bun);

    let probes = ShellProbes {
        probes: vec![
            probe("fish", ProbeMode::Terminal, vec![shims]),
            probe("zsh", ProbeMode::Command, vec![tmp.path().join(".bun/bin")]),
        ],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let conflict = findings
        .iter()
        .find(|f| f.severity == Severity::Attention && f.meta_str("runtime") == Some("bun"))
        .expect("expected Attention duplicate finding for bun");
    assert!(
        conflict.detail.contains("mise 1.5.0"),
        "{}",
        conflict.detail
    );
    assert!(
        conflict.detail.contains("fish (terminal)"),
        "{}",
        conflict.detail
    );
    assert!(
        conflict.detail.contains("standalone unknown"),
        "{}",
        conflict.detail
    );
    assert!(
        conflict.detail.contains("zsh (command)"),
        "{}",
        conflict.detail
    );
    let copies = conflict.meta["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 2);
}

#[tokio::test]
async fn homebrew_and_uv_pythons_are_discovered_and_homebrew_is_inventory_only() {
    let tmp = tempfile::tempdir().unwrap();
    let brew_node = mk_version_dir(tmp.path(), "homebrew/Cellar/node/22.14.0");
    mk_exe(&brew_node.join("bin/node"));
    let brew_py = mk_version_dir(tmp.path(), "homebrew/Cellar/python@3.14/3.14.2");
    mk_exe(&brew_py.join("bin/python3"));
    // Non-runtime formula must be ignored.
    mk_version_dir(tmp.path(), "homebrew/Cellar/node_exporter/1.9.0");

    let uv_py = mk_version_dir(
        tmp.path(),
        ".local/share/uv/python/cpython-3.13.18-macos-aarch64-none",
    );
    mk_exe(&uv_py.join("bin/python3"));
    symlink(
        &uv_py,
        tmp.path()
            .join(".local/share/uv/python/cpython-3.13-macos-aarch64-none"),
    )
    .unwrap();
    std::fs::create_dir_all(tmp.path().join(".local/share/uv/python/.temp")).unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert!(
        !findings
            .iter()
            .any(|f| f.meta_str("formula") == Some("node_exporter")),
        "non-runtime Homebrew formula must be ignored"
    );

    let hb_node = findings
        .iter()
        .find(|f| {
            f.meta_str("manager") == Some("homebrew") && f.meta_str("runtime") == Some("node")
        })
        .unwrap();
    assert_eq!(hb_node.meta_str("version"), Some("22.14.0"));
    assert_eq!(hb_node.severity, Severity::Info);
    assert!(hb_node.remedies.is_empty());
    assert!(hb_node
        .meta_str("kept_because")
        .unwrap()
        .contains("Homebrew"));

    let uv_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.meta_str("manager") == Some("uv"))
        .collect();
    assert_eq!(uv_findings.len(), 1);
    assert_eq!(uv_findings[0].meta_str("version"), Some("3.13.18"));
    assert_eq!(
        uv_findings[0].meta_strs("aliases"),
        vec!["cpython-3.13-macos-aarch64-none"]
    );

    // python exists in both homebrew and uv -> Attention conflict finding.
    assert!(findings
        .iter()
        .any(|f| f.severity == Severity::Attention && f.meta_str("runtime") == Some("python")));
}

#[tokio::test]
async fn rustup_pinned_and_overridden_toolchains_are_not_reclaimable() {
    let tmp = tempfile::tempdir().unwrap();
    mk_version_dir(tmp.path(), ".rustup/toolchains/stable-aarch64-apple-darwin");
    mk_version_dir(tmp.path(), ".rustup/toolchains/1.90.0-aarch64-apple-darwin");
    mk_version_dir(
        tmp.path(),
        ".rustup/toolchains/nightly-2025-11-01-aarch64-apple-darwin",
    );
    let stale_dir = mk_version_dir(tmp.path(), ".rustup/toolchains/1.75.0-aarch64-apple-darwin");

    // Directory override in ~/.rustup/settings.toml pins `nightly` (matching dated nightly).
    std::fs::write(
        tmp.path().join(".rustup/settings.toml"),
        "version = \"12\"\ndefault_toolchain = \"stable-aarch64-apple-darwin\"\n\n[overrides]\n\"/workspace/exp\" = \"nightly\"\n",
    )
    .unwrap();

    // Project rust-toolchain.toml pins `1.90` (matching `1.90.0-aarch64-apple-darwin`).
    let proj = tmp.path().join("code/pinned-crate");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"pinned\"\n").unwrap();
    std::fs::write(
        proj.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.90\"\n",
    )
    .unwrap();

    let mock = ok_lsof_mock().on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (active, default)\n1.90.0-aarch64-apple-darwin\nnightly-2025-11-01-aarch64-apple-darwin\n1.75.0-aarch64-apple-darwin\n",
    );
    let rustup_proxy_bin = tmp.path().join("homebrew/opt/rustup/bin");
    mk_exe(&rustup_proxy_bin.join("rustc"));
    let probes = ShellProbes {
        probes: vec![probe("zsh", ProbeMode::Terminal, vec![rustup_proxy_bin])],
    };
    let (ctx, mut rx) = ctx_with(&tmp, mock, probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let find_tc = |name: &str| {
        findings
            .iter()
            .find(|f| f.meta_str("version") == Some(name))
            .unwrap_or_else(|| panic!("missing toolchain {name}"))
    };

    let stable = find_tc("stable-aarch64-apple-darwin");
    assert_eq!(stable.severity, Severity::Info);
    assert_eq!(stable.meta["is_default"], true);
    assert_eq!(stable.meta_strs("picked_by"), vec!["zsh (terminal)"]);
    assert!(stable.remedies.is_empty());

    let pinned = find_tc("1.90.0-aarch64-apple-darwin");
    assert_eq!(pinned.severity, Severity::Info);
    assert!(pinned.remedies.is_empty());
    assert!(pinned
        .meta_str("kept_because")
        .unwrap()
        .contains("pinned-crate"));

    let overridden = find_tc("nightly-2025-11-01-aarch64-apple-darwin");
    assert_eq!(overridden.severity, Severity::Info);
    assert!(overridden.remedies.is_empty());
    assert!(overridden
        .meta_str("kept_because")
        .unwrap()
        .contains("override"));

    let stale = find_tc("1.75.0-aarch64-apple-darwin");
    assert_eq!(stale.severity, Severity::Reclaimable);
    assert!(matches!(
        stale.remedies.as_slice(),
        [Remedy {
            command: RemedyCommand::Shell { program, args },
            destructive: true,
            guard: Some(Guard::UnusedRuntime { root, command }),
            ..
        }] if program == "rustup"
            && args == &["toolchain", "uninstall", "1.75.0-aarch64-apple-darwin"]
            && root == &stale_dir
            && command == "rustc"
    ));

    // A running process holding a file in the non-default toolchain blocks removal.
    let held_bin = stale_dir.join("bin/rustc");
    mk_exe(&held_bin);
    let held_str = held_bin.display().to_string();
    let mock_held = lsof_mock_with(&[&held_str]).on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (active, default)\n1.75.0-aarch64-apple-darwin\n",
    );
    let (ctx, mut rx) = ctx_with(&tmp, mock_held, complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    let held_tc = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.75.0-aarch64-apple-darwin"))
        .unwrap();
    assert_eq!(held_tc.severity, Severity::Info);
    assert!(held_tc.remedies.is_empty());
    assert!(held_tc
        .meta_str("kept_because")
        .unwrap()
        .contains("running process"));
}

#[tokio::test]
async fn asdf_volta_and_pyenv_shims_block_removal() {
    let tmp = tempfile::tempdir().unwrap();
    mk_version_dir(tmp.path(), ".asdf/installs/ruby/3.3.0");
    mk_version_dir(tmp.path(), ".volta/tools/image/node/20.11.0");
    mk_version_dir(tmp.path(), ".pyenv/versions/3.12.2");

    let asdf_shims = tmp.path().join(".asdf/shims");
    let volta_bin = tmp.path().join(".volta/bin");
    let pyenv_shims = tmp.path().join(".pyenv/shims");
    mk_exe(&asdf_shims.join("ruby"));
    mk_exe(&volta_bin.join("node"));
    mk_exe(&pyenv_shims.join("python3"));

    let probes = ShellProbes {
        probes: vec![probe(
            "zsh",
            ProbeMode::Terminal,
            vec![asdf_shims, volta_bin, pyenv_shims],
        )],
    };
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), probes);
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(findings.len(), 3);
    for f in &findings {
        assert_eq!(f.meta_strs("picked_by"), vec!["zsh (terminal)"]);
        assert!(f.remedies.is_empty(), "shim must block removal: {f:?}");
        assert!(f.meta_str("kept_because").unwrap().contains("shim"));
    }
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
    assert!(rx.try_recv().is_err());
}

#[test]
fn pin_and_rust_channel_matching_are_fail_closed() {
    // Partial and semver pins
    assert!(pin_matches("node", "v22.4.1", &[], Some("22")));
    assert!(!pin_matches("node", "v20.5.0", &[], Some("22")));
    assert!(pin_matches("node", "v20.5.0", &[], Some("^20")));
    assert!(!pin_matches("node", "v18.16.0", &[], Some("^20")));
    assert!(pin_matches("node", "v18.16.0", &[], Some("lts/*")));
    assert!(pin_matches("bun", "1.5.0", &[], Some("latest")));
    assert!(pin_matches("bun", "unknown", &[], Some("1.5.0")));

    // Rust channel matching
    assert!(rust_spec_matches("1.90.0-aarch64-apple-darwin", "1.90"));
    assert!(!rust_spec_matches("1.89.0-aarch64-apple-darwin", "1.90"));
    assert!(!rust_spec_matches("1.900.0-aarch64-apple-darwin", "1.90"));
    assert!(rust_spec_matches(
        "nightly-2025-11-01-aarch64-apple-darwin",
        "nightly"
    ));
    assert!(rust_spec_matches("nightly-aarch64-apple-darwin", "nightly"));
    assert!(!rust_spec_matches(
        "nightly-2025-10-01-aarch64-apple-darwin",
        "nightly-2025-11-01"
    ));
    assert!(!rust_spec_matches("1.75.0-aarch64-apple-darwin", "stable"));
}
