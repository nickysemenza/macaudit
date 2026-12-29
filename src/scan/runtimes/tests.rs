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
            guard: Some(Guard::UnusedRuntime { root, command, .. }),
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
            guard: Some(Guard::UnusedRuntime { root, command, .. }),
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
            guard: Some(Guard::UnusedRuntime { root, command, .. }),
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
    let v = mk_version_dir(tmp.path(), ".nvm/versions/node/v20.5.0");
    mk_exe(&v.join("bin/node"));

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
    for ver in ["v18.16.0", "v20.5.0", "v22.4.1"] {
        let d = mk_version_dir(tmp.path(), &format!(".nvm/versions/node/{ver}"));
        mk_exe(&d.join("bin/node"));
    }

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

    let m20 = mk_version_dir(tmp.path(), ".local/share/mise/installs/node/20.5.0");
    mk_exe(&m20.join("bin/node"));
    let m22 = mk_version_dir(tmp.path(), ".local/share/mise/installs/node/22.1.0");
    mk_exe(&m22.join("bin/node"));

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
    let tc_stable = mk_version_dir(tmp.path(), ".rustup/toolchains/stable-aarch64-apple-darwin");
    mk_exe(&tc_stable.join("bin/rustc"));
    let tc_190 = mk_version_dir(tmp.path(), ".rustup/toolchains/1.90.0-aarch64-apple-darwin");
    mk_exe(&tc_190.join("bin/rustc"));
    let tc_nightly = mk_version_dir(
        tmp.path(),
        ".rustup/toolchains/nightly-2025-11-01-aarch64-apple-darwin",
    );
    mk_exe(&tc_nightly.join("bin/rustc"));
    let stale_dir = mk_version_dir(tmp.path(), ".rustup/toolchains/1.75.0-aarch64-apple-darwin");
    mk_exe(&stale_dir.join("bin/rustc"));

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
            guard: Some(Guard::UnusedRuntime { root, command, .. }),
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
    let rb = mk_version_dir(tmp.path(), ".asdf/installs/ruby/3.3.0");
    mk_exe(&rb.join("bin/ruby"));
    let vn = mk_version_dir(tmp.path(), ".volta/tools/image/node/20.11.0");
    mk_exe(&vn.join("bin/node"));
    let py = mk_version_dir(tmp.path(), ".pyenv/versions/3.12.2");
    mk_exe(&py.join("bin/python3"));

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

#[tokio::test]
async fn finding1_rejects_unrelated_dir_and_keeps_symlinked_versions_root_review_only() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Symlinked ~/.nvm/versions/node pointing to an unrelated folder with Documents/tax.csv.
    let unrelated = tmp.path().join("unrelated");
    std::fs::create_dir_all(unrelated.join("Documents")).unwrap();
    std::fs::write(unrelated.join("Documents/tax.csv"), "a,b\n1,2\n").unwrap();
    std::fs::create_dir_all(tmp.path().join(".nvm/versions")).unwrap();
    symlink(&unrelated, tmp.path().join(".nvm/versions/node")).unwrap();

    // 2. Real directory under ~/.pyenv/versions with an arbitrary name and no python binary.
    let fake_py = tmp.path().join(".pyenv/versions/notes");
    std::fs::create_dir_all(&fake_py).unwrap();
    std::fs::write(fake_py.join("todo.txt"), "buy milk\n").unwrap();

    // 3. Legitimately relocated ~/.fnm/node-versions symlink containing a real Node install.
    let external_fnm = tmp.path().join("external-fnm/v20.11.0");
    mk_exe(&external_fnm.join("installation/bin/node"));
    std::fs::create_dir_all(tmp.path().join(".fnm")).unwrap();
    symlink(
        tmp.path().join("external-fnm"),
        tmp.path().join(".fnm/node-versions"),
    )
    .unwrap();

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert!(
        !findings
            .iter()
            .any(|f| f.meta_str("version") == Some("Documents")),
        "unrelated Documents dir must not be accepted as a runtime: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.meta_str("version") == Some("notes")),
        "non-install pyenv notes dir must not be accepted as a runtime: {findings:?}"
    );
    let fnm = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("fnm") && f.meta_str("version") == Some("v20.11.0"))
        .expect("relocated real fnm install should still be listed as review-only");
    assert_eq!(fnm.severity, Severity::Info);
    assert!(
        fnm.remedies.is_empty(),
        "relocated versions root must be review-only: {fnm:?}"
    );
    assert!(
        fnm.meta_str("kept_because").is_some(),
        "relocated versions root must explain why it is kept"
    );
}

fn mock_shell_probes(
    mut mock: MockCommandRunner,
    home: &Path,
    path_dir: &Path,
) -> MockCommandRunner {
    for (name, program) in crate::scan::shell_probe::installed_shells() {
        for mode in [ProbeMode::Terminal, ProbeMode::Command] {
            let args = crate::scan::shell_probe::probe_args(home, name, &program, mode);
            let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
            mock = mock.on(
                "/usr/bin/env",
                &args_ref,
                &format!("\n__MACAUDIT_PATH__{}\n", path_dir.display()),
            );
        }
    }
    mock
}

struct NoopTrash;
impl crate::remedy::TrashOps for NoopTrash {
    fn trash(&self, _path: &Path) -> anyhow::Result<()> {
        panic!("tests must not execute real Trash operations")
    }
}

struct NoopClipboard;
impl crate::remedy::ClipboardOps for NoopClipboard {
    fn copy(&self, _text: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

fn test_exec_deps(home: &Path, mock: MockCommandRunner) -> crate::cleanup::ExecDeps {
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    crate::cleanup::ExecDeps {
        runner: Arc::new(mock),
        trash: Arc::new(NoopTrash),
        clipboard: Arc::new(NoopClipboard),
        paths: Arc::new(Paths::from_home(home)),
        config: Arc::new(cfg),
        delete_mode: crate::config::DeleteMode::Rm,
    }
}

fn bus_with_tree(tree: Arc<crate::scan::walk::DirTree>) -> Arc<crate::attribution::bus::ScanBus> {
    let bus = crate::attribution::bus::ScanBus::new();
    let tok = tokio_util::sync::CancellationToken::new();
    bus.begin(1, &[(ScannerId::Fs, tok)]);
    bus.observe(&ScanEvent::DirTree {
        scanner: ScannerId::Fs,
        gen: 1,
        tree,
    });
    bus.observe(&ScanEvent::Finished {
        scanner: ScannerId::Fs,
        gen: 1,
        duration: std::time::Duration::ZERO,
    });
    bus
}

#[tokio::test]
async fn finding3_still_unused_catches_new_nvm_default_and_bun_globals() {
    let tmp = tempfile::tempdir().unwrap();
    let node_dir = mk_version_dir(tmp.path(), ".nvm/versions/node/v20.5.0");
    mk_exe(&node_dir.join("bin/node"));
    let bun_bin = tmp.path().join(".bun/bin/bun");
    mk_exe(&bun_bin);

    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let nvm_f = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .expect("expected nvm finding");
    let bun_f = findings
        .iter()
        .find(|f| {
            f.meta_str("manager") == Some("standalone") && f.meta_str("command") == Some("bun")
        })
        .expect("expected bun finding");
    assert_eq!(nvm_f.remedies.len(), 1);
    assert_eq!(bun_f.remedies.len(), 1);

    // After scan: establish new nvm default and add a global Bun package.
    std::fs::create_dir_all(tmp.path().join(".nvm/alias")).unwrap();
    std::fs::write(tmp.path().join(".nvm/alias/default"), "v20.5.0\n").unwrap();
    std::fs::create_dir_all(tmp.path().join(".bun/install/global")).unwrap();
    std::fs::write(
        tmp.path().join(".bun/install/global/package.json"),
        r#"{"dependencies": {"biome": "^1.0.0"}}"#,
    )
    .unwrap();

    let empty_bin = tmp.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let mock = mock_shell_probes(ok_lsof_mock(), tmp.path(), &empty_bin);

    let engine = crate::remedy::RemedyEngine::new(crate::config::DeleteMode::Rm);
    let actions = engine.plan(&[
        (nvm_f.id, nvm_f.remedies[0].clone()),
        (bun_f.id, bun_f.remedies[0].clone()),
    ]);
    let deps = test_exec_deps(tmp.path(), mock);
    let (report, _) = crate::cleanup::preflight_refresh(
        &actions,
        &deps,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;

    assert!(
        report.ok.is_empty(),
        "neither newly-defaulted nvm nor newly-depended bun may be approved: {report:?}"
    );
    assert_eq!(report.refused.len(), 2);
}

#[tokio::test]
async fn finding4_cleanup_refuses_mise_and_rustup_when_manager_points_elsewhere() {
    let tmp = tempfile::tempdir().unwrap();
    let mise_node = mk_version_dir(tmp.path(), ".local/share/mise/installs/node/20.5.0");
    mk_exe(&mise_node.join("bin/node"));
    let rust_tc = mk_version_dir(tmp.path(), ".rustup/toolchains/1.75.0-aarch64-apple-darwin");
    mk_exe(&rust_tc.join("bin/rustc"));
    let stable_tc = mk_version_dir(tmp.path(), ".rustup/toolchains/stable-aarch64-apple-darwin");
    mk_exe(&stable_tc.join("bin/rustc"));
    std::fs::write(
        tmp.path().join(".rustup/settings.toml"),
        "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
    )
    .unwrap();

    let scan_mock = ok_lsof_mock().on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (active, default)\n1.75.0-aarch64-apple-darwin\n",
    );
    let (ctx, mut rx) = ctx_with(&tmp, scan_mock, complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let mise_f = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("mise"))
        .expect("expected mise finding");
    let rust_f = findings
        .iter()
        .find(|f| f.meta_str("version") == Some("1.75.0-aarch64-apple-darwin"))
        .expect("expected rustup finding");
    assert_eq!(mise_f.remedies.len(), 1);
    assert_eq!(rust_f.remedies.len(), 1);

    // At cleanup, mise where and rustup which report DIFFERENT roots.
    let other_mise = tmp.path().join("other-mise/installs/node/20.5.0");
    mk_exe(&other_mise.join("bin/node"));
    let other_rust = tmp
        .path()
        .join("other-rustup/toolchains/1.75.0-aarch64-apple-darwin/bin/rustc");
    mk_exe(&other_rust);

    let empty_bin = tmp.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let mock = mock_shell_probes(
        ok_lsof_mock()
            .on(
                "mise",
                &["where", "node@20.5.0"],
                &format!("{}\n", other_mise.display()),
            )
            .on(
                "rustup",
                &["toolchain", "list"],
                "stable-aarch64-apple-darwin (active, default)\n1.75.0-aarch64-apple-darwin\n",
            )
            .on(
                "rustup",
                &[
                    "which",
                    "rustc",
                    "--toolchain",
                    "1.75.0-aarch64-apple-darwin",
                ],
                &format!("{}\n", other_rust.display()),
            ),
        tmp.path(),
        &empty_bin,
    );

    let engine = crate::remedy::RemedyEngine::new(crate::config::DeleteMode::Rm);
    let actions = engine.plan(&[
        (mise_f.id, mise_f.remedies[0].clone()),
        (rust_f.id, rust_f.remedies[0].clone()),
    ]);
    let deps = test_exec_deps(tmp.path(), mock);
    let (report, _) = crate::cleanup::preflight_refresh(
        &actions,
        &deps,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;

    assert!(
        report.ok.is_empty(),
        "mise/rustup resolving to another root must be refused: {report:?}"
    );
    assert_eq!(report.refused.len(), 2);
}

#[tokio::test]
async fn finding5_direct_pins_asdf_multi_volta_defaults_and_rustup_active() {
    let tmp = tempfile::tempdir().unwrap();
    // 1. nvm 20.1.0 pinned by .nvmrc in a project with a dependency-free package.json.
    mk_exe(&tmp.path().join(".nvm/versions/node/v20.1.0/bin/node"));
    let proj_nvm = tmp.path().join("code/empty-pkg");
    std::fs::create_dir_all(&proj_nvm).unwrap();
    std::fs::write(proj_nvm.join("package.json"), "{}\n").unwrap();
    std::fs::write(proj_nvm.join(".nvmrc"), "20.1.0\n").unwrap();

    // 2. asdf 16.0.0 as second version in .tool-versions `nodejs 22.0.0 16.0.0`.
    mk_exe(&tmp.path().join(".asdf/installs/nodejs/16.0.0/bin/node"));
    let proj_asdf = tmp.path().join("code/multi-asdf");
    std::fs::create_dir_all(&proj_asdf).unwrap();
    std::fs::write(proj_asdf.join(".tool-versions"), "nodejs 22.0.0 16.0.0\n").unwrap();

    // 3. Volta 18.1.0 selected in tools/user/platform.json without volta shim on PATH,
    //    plus Volta 20.11.0 pinned in package.json `volta.node`.
    mk_exe(&tmp.path().join(".volta/tools/image/node/18.1.0/bin/node"));
    mk_exe(&tmp.path().join(".volta/tools/image/node/20.11.0/bin/node"));
    std::fs::create_dir_all(tmp.path().join(".volta/tools/user")).unwrap();
    std::fs::write(
        tmp.path().join(".volta/tools/user/platform.json"),
        r#"{"node":{"runtime":"18.1.0","npm":"9.0.0"}}"#,
    )
    .unwrap();
    let proj_volta = tmp.path().join("code/volta-app");
    std::fs::create_dir_all(&proj_volta).unwrap();
    std::fs::write(
        proj_volta.join("package.json"),
        r#"{"volta":{"node":"20.11.0"}}"#,
    )
    .unwrap();

    // 4. Rustup nightly reported as `(active)` while stable is `(default)`.
    mk_exe(
        &tmp.path()
            .join(".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc"),
    );
    mk_exe(
        &tmp.path()
            .join(".rustup/toolchains/nightly-aarch64-apple-darwin/bin/rustc"),
    );
    std::fs::write(
        tmp.path().join(".rustup/settings.toml"),
        "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
    )
    .unwrap();

    // 5. .ruby-version, .bun-version, package.json engines.
    mk_exe(&tmp.path().join(".asdf/installs/ruby/3.3.4/bin/ruby"));
    mk_exe(
        &tmp.path()
            .join(".local/share/mise/installs/bun/1.2.3/bin/bun"),
    );
    let proj_misc = tmp.path().join("code/misc");
    std::fs::create_dir_all(&proj_misc).unwrap();
    std::fs::write(proj_misc.join(".ruby-version"), "3.3.4\n").unwrap();
    std::fs::write(proj_misc.join(".bun-version"), "1.2.3\n").unwrap();

    let mock = ok_lsof_mock().on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (default)\nnightly-aarch64-apple-darwin (active)\n",
    );
    let (ctx, mut rx) = ctx_with(&tmp, mock, complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    for (mgr, ver) in [
        ("nvm", "v20.1.0"),
        ("asdf", "16.0.0"),
        ("volta", "18.1.0"),
        ("volta", "20.11.0"),
        ("rustup", "nightly-aarch64-apple-darwin"),
        ("asdf", "3.3.4"),
        ("mise", "1.2.3"),
    ] {
        let f = findings
            .iter()
            .find(|f| f.meta_str("manager") == Some(mgr) && f.meta_str("version") == Some(ver))
            .unwrap_or_else(|| panic!("missing {mgr} {ver} in {findings:?}"));
        assert!(
            f.remedies.is_empty(),
            "{mgr} {ver} must be protected, not offered for removal: {f:?}"
        );
    }
}

#[tokio::test]
async fn finding6_excluded_home_folder_blocks_removal_while_library_does_not() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let uv_py = home.join(".local/share/uv/python/cpython-3.11.9-macos-aarch64-none");
    mk_exe(&uv_py.join("bin/python3"));

    // Create an excluded project under Home holding a venv pointing to uv Python 3.11.
    let secret = home.join("code/secret");
    std::fs::create_dir_all(secret.join(".venv")).unwrap();
    std::fs::write(
        secret.join(".venv/pyvenv.cfg"),
        format!("home = {}/bin\n", uv_py.display()),
    )
    .unwrap();

    // Walk Home excluding `~/code/secret`.
    let res = crate::scan::walk::walk(
        &home,
        crate::scan::walk::WalkOptions {
            excludes: vec![secret.clone()],
            ..Default::default()
        },
        &crate::scan::walk::NoVisitor,
        None,
        &|| false,
    );
    let tree = Arc::new(crate::scan::walk::DirTree::from_result(
        home.clone(),
        res,
        std::time::Instant::now(),
    ));
    let bus = bus_with_tree(tree);

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut config = Config::default();
    config.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(config),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::with_bus(bus).scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let py = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("uv"))
        .expect("expected uv python finding");
    assert!(
        py.remedies.is_empty(),
        "excluded folder under Home must withhold removal: {py:?}"
    );
    assert!(
        py.meta_str("kept_because").unwrap_or("").contains("secret")
            || py
                .meta_str("kept_because")
                .unwrap_or("")
                .contains("excluded"),
        "reason should name the excluded folder or count: {:?}",
        py.meta_str("kept_because")
    );
}

#[tokio::test]
async fn finding7_arbitrary_home_symlink_and_binary_non_ascii_plist_keep_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("café-home");
    std::fs::create_dir_all(&base).unwrap();
    let home = base.canonicalize().unwrap();

    // 1. Link ~/dev/node24 into an fnm installation (outside PATH / .local/bin / fnm/aliases).
    let fnm_node = home.join(".fnm/node-versions/v24.0.0/installation/bin/node");
    mk_exe(&fnm_node);
    std::fs::create_dir_all(home.join("dev")).unwrap();
    symlink(&fnm_node, home.join("dev/node24")).unwrap();

    // 2. Binary plist with non-ASCII path referencing an nvm node installation.
    let nvm_node = home.join(".nvm/versions/node/v22.5.0/bin/node");
    mk_exe(&nvm_node);
    let agents = home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    let mut dict = plist::Dictionary::new();
    dict.insert("Label".into(), plist::Value::String("com.test.node".into()));
    dict.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![
            plist::Value::String(nvm_node.to_string_lossy().into_owned()),
            plist::Value::String("server.js".into()),
        ]),
    );
    plist::Value::Dictionary(dict)
        .to_file_binary(agents.join("com.test.node.plist"))
        .unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut config = Config::default();
    config.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(config),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let fnm = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("fnm"))
        .expect("expected fnm finding");
    assert!(
        fnm.remedies.is_empty(),
        "~/dev/node24 link into fnm must keep it: {fnm:?}"
    );
    let nvm = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .expect("expected nvm finding");
    assert!(
        nvm.remedies.is_empty(),
        "binary plist with non-ASCII path must keep nvm copy: {nvm:?}"
    );
}

#[tokio::test]
async fn finding13_externally_hard_linked_runtime_subtracts_shared_bytes_from_size() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let fnm_dir = home.join(".fnm/node-versions/v20.11.0");
    let node_bin = fnm_dir.join("installation/bin/node");
    mk_exe(&node_bin);
    // Write enough bytes to allocate real disk blocks, then hard-link it outside the root.
    std::fs::write(&node_bin, vec![b'A'; 16384]).unwrap();
    let external = home.join("kept-hardlink-node");
    std::fs::hard_link(&node_bin, &external).unwrap();

    // Provide a completed DirTree covering Home (the cached-tree path).
    let res = crate::scan::walk::walk(
        &home,
        crate::scan::walk::WalkOptions::default(),
        &crate::scan::walk::NoVisitor,
        None,
        &|| false,
    );
    let tree = Arc::new(crate::scan::walk::DirTree::from_result(
        home.clone(),
        res,
        std::time::Instant::now(),
    ));
    let bus = bus_with_tree(tree);

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut config = Config::default();
    config.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(config),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::with_bus(bus).scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let fnm = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("fnm"))
        .expect("expected fnm finding");
    let total = fnm.meta["total_bytes"]
        .as_u64()
        .expect("meta.total_bytes should hold full allocation");
    assert!(
        total >= 16384,
        "total allocation should be >= 16384, got {total}"
    );
    assert_eq!(
        fnm.size_bytes,
        Some(0),
        "size_bytes must equal freeable bytes (0 when only file is externally hard-linked)"
    );
    assert_eq!(fnm.remedies[0].reclaims_bytes, Some(0));
}

#[tokio::test]
async fn finding1_executable_checks_and_cleanup_recheck() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();

    // Non-executable regular file is rejected.
    let non_exec = home.join(".nvm/versions/node/v18.0.0");
    std::fs::create_dir_all(non_exec.join("bin")).unwrap();
    std::fs::write(non_exec.join("bin/node"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(
        non_exec.join("bin/node"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    // Symlink pointing outside root is rejected.
    let outside_exe = home.join("outside-bin");
    mk_exe(&outside_exe);
    let escaped = home.join(".nvm/versions/node/v19.0.0");
    std::fs::create_dir_all(escaped.join("bin")).unwrap();
    symlink(&outside_exe, escaped.join("bin/node")).unwrap();

    // Symlink resolving inside root to an executable is accepted.
    let in_root = home.join(".nvm/versions/node/v20.0.0");
    mk_exe(&in_root.join("libexec/real-node"));
    std::fs::create_dir_all(in_root.join("bin")).unwrap();
    symlink("../libexec/real-node", in_root.join("bin/node")).unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    assert_eq!(
        findings.len(),
        1,
        "only v20.0.0 should be accepted: {findings:?}"
    );
    let v20 = &findings[0];
    assert_eq!(v20.meta_str("version"), Some("v20.0.0"));
    assert_eq!(v20.remedies.len(), 1);

    // Before cleanup, delete bin/node inside v20.0.0 -> cleanup must refuse!
    std::fs::remove_file(in_root.join("bin/node")).unwrap();
    let empty_bin = home.join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let mock = mock_shell_probes(ok_lsof_mock(), &home, &empty_bin);
    let engine = crate::remedy::RemedyEngine::new(crate::config::DeleteMode::Rm);
    let actions = engine.plan(&[(v20.id, v20.remedies[0].clone())]);
    let deps = test_exec_deps(&home, mock);
    let (report, _) = crate::cleanup::preflight_refresh(
        &actions,
        &deps,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(report.ok.is_empty());
    assert_eq!(report.refused.len(), 1);
    assert!(
        report.refused[0].reason.contains("executable"),
        "expected executable check failure, got: {}",
        report.refused[0].reason
    );
}

#[tokio::test]
async fn finding3_old_saved_plan_fails_closed_and_new_project_pin_refuses_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();

    // 1. Old saved plan JSON without new identity fields must deserialize cleanly and fail closed.
    let old_json = serde_json::json!({
        "kind": "unused_runtime",
        "root": home.join(".nvm/versions/node/v20.5.0"),
        "command": "node",
    });
    let old_guard: Guard = serde_json::from_value(old_json).expect("old plan must not panic");
    let empty_bin = home.join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let mock = mock_shell_probes(ok_lsof_mock(), &home, &empty_bin);
    let old_remedy = Remedy::new(
        "Move to Trash",
        RemedyCommand::Trash {
            path: home.join(".nvm/versions/node/v20.5.0"),
        },
    )
    .destructive()
    .guard(old_guard);
    let engine = crate::remedy::RemedyEngine::new(crate::config::DeleteMode::Rm);
    let old_actions = engine.plan(&[(
        crate::model::FindingId::new(crate::model::FindingKind::RuntimeVersion, "old"),
        old_remedy,
    )]);
    let deps = test_exec_deps(&home, mock);
    let (old_report, _) = crate::cleanup::preflight_refresh(
        &old_actions,
        &deps,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(old_report.ok.is_empty());
    assert_eq!(old_report.refused.len(), 1);
    assert!(
        old_report.refused[0].reason.contains("older plan"),
        "unexpected refusal reason: {}",
        old_report.refused[0].reason
    );

    // 2. Recorded project gains a new .nvmrc pin after scan -> cleanup refuses!
    let node_dir = home.join(".nvm/versions/node/v20.5.0");
    mk_exe(&node_dir.join("bin/node"));
    let proj = home.join("code/my-app");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("package.json"), "{}\n").unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;
    let nvm_f = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .unwrap();
    assert_eq!(nvm_f.remedies.len(), 1);

    // Positive check: before adding the pin, cleanup approves!
    let actions = engine.plan(&[(nvm_f.id, nvm_f.remedies[0].clone())]);
    let deps_ok = test_exec_deps(&home, mock_shell_probes(ok_lsof_mock(), &home, &empty_bin));
    let (ok_report, _) = crate::cleanup::preflight_refresh(
        &actions,
        &deps_ok,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert_eq!(
        ok_report.ok.len(),
        1,
        "unchanged unused runtime should pass: {ok_report:?}"
    );

    // Now add .nvmrc inside the recorded project -> cleanup refuses!
    std::fs::write(proj.join(".nvmrc"), "20.5.0\n").unwrap();
    let deps_pin = test_exec_deps(&home, mock_shell_probes(ok_lsof_mock(), &home, &empty_bin));
    let (pin_report, _) = crate::cleanup::preflight_refresh(
        &actions,
        &deps_pin,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
    assert!(pin_report.ok.is_empty());
    assert_eq!(pin_report.refused.len(), 1);
    assert!(
        pin_report.refused[0].reason.contains("my-app"),
        "expected project pin refusal, got: {}",
        pin_report.refused[0].reason
    );
}

#[tokio::test]
async fn finding4_scan_respects_mise_and_rustup_env_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    mk_exe(&home.join(".local/share/mise/installs/node/20.5.0/bin/node"));
    mk_exe(&home.join(".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc"));
    mk_exe(&home.join(".rustup/toolchains/1.75.0-aarch64-apple-darwin/bin/rustc"));
    std::fs::write(
        home.join(".rustup/settings.toml"),
        "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
    )
    .unwrap();

    for (label, env) in [
        (
            "MISE_DATA_DIR",
            super::discover::ManagerEnv {
                mise_data_dir: Some(home.join("alt-mise")),
                rustup_home: Some(home.join("alt-rustup")),
                ..Default::default()
            },
        ),
        (
            "MISE_INSTALLS_DIR",
            super::discover::ManagerEnv {
                mise_installs_dir: Some(home.join("alt-installs")),
                rustup_toolchain: Some("1.75.0".into()),
                ..Default::default()
            },
        ),
        (
            "XDG_DATA_HOME",
            super::discover::ManagerEnv {
                xdg_data_home: Some(home.join("alt-xdg")),
                rustup_home: Some(home.join("alt-rustup")),
                ..Default::default()
            },
        ),
    ] {
        let mock = ok_lsof_mock().on(
            "rustup",
            &["toolchain", "list"],
            "stable-aarch64-apple-darwin (default)\n1.75.0-aarch64-apple-darwin\n",
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let mut cfg = Config::default();
        cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
        let paths = Paths::from_home(&home);
        paths
            .shell_probes
            .set(Arc::new(complete_empty_probes(&home)))
            .unwrap();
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
        for f in &findings {
            assert!(
                f.remedies.is_empty(),
                "{label}: mismatched env or active RUSTUP_TOOLCHAIN must keep {}: {f:?}",
                f.title
            );
        }
    }
}

#[tokio::test]
async fn finding6_library_and_trash_excluded_do_not_block_and_report_coverage() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    mk_exe(&home.join(".nvm/versions/node/v20.5.0/bin/node"));
    std::fs::create_dir_all(home.join("Library/Mail")).unwrap();
    std::fs::create_dir_all(home.join(".Trash")).unwrap();

    // Exclude ~/Library/Mail and ~/.Trash -> tolerated (non-blocking), named in coverage!
    let res = crate::scan::walk::walk(
        &home,
        crate::scan::walk::WalkOptions {
            excludes: vec![home.join("Library/Mail"), home.join(".Trash")],
            ..Default::default()
        },
        &crate::scan::walk::NoVisitor,
        None,
        &|| false,
    );
    let tree = Arc::new(crate::scan::walk::DirTree::from_result(
        home.clone(),
        res,
        std::time::Instant::now(),
    ));
    let bus = bus_with_tree(tree);

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(&home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx = ScanCtx {
        tx,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg),
        paths: Arc::new(paths),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::with_bus(bus).scan(ctx).await.unwrap();
    let findings = drain(&mut rx).await;

    let nvm = findings
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .unwrap();
    assert_eq!(
        nvm.severity,
        Severity::Reclaimable,
        "~/Library and ~/.Trash exclusions must not block removal: {nvm:?}"
    );
    assert_eq!(nvm.remedies.len(), 1);
    let cov = nvm
        .coverage
        .as_deref()
        .expect("tolerated unchecked folders must be named in coverage");
    assert!(
        cov.contains("~/Library"),
        "coverage missing ~/Library: {cov}"
    );
    assert!(cov.contains("~/.Trash"), "coverage missing ~/.Trash: {cov}");

    // Truncated project index (`project_time_budget_secs = 0`) must block removal.
    let (tx2, mut rx2) = tokio::sync::mpsc::channel(256);
    let mut cfg2 = Config::default();
    cfg2.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    cfg2.tools.project_time_budget_secs = 0;
    let paths2 = Paths::from_home(&home);
    paths2
        .shell_probes
        .set(Arc::new(complete_empty_probes(&home)))
        .unwrap();
    let ctx2 = ScanCtx {
        tx: tx2,
        token: tokio_util::sync::CancellationToken::new(),
        gen: 1,
        config: Arc::new(cfg2),
        paths: Arc::new(paths2),
        runner: Arc::new(ok_lsof_mock()),
        current: ScannerId::Runtimes,
        repo_tx: None,
        repo_rx: None,
        fs_discovery_only: false,
    };
    RuntimesScanner::default().scan(ctx2).await.unwrap();
    let findings2 = drain(&mut rx2).await;
    let nvm2 = findings2
        .iter()
        .find(|f| f.meta_str("manager") == Some("nvm"))
        .unwrap();
    assert!(
        nvm2.remedies.is_empty(),
        "truncated project pin search must block removal: {nvm2:?}"
    );
}

/// Scan a Home prepared by `setup` and return why `manager`'s copy was kept,
/// or `None` when its removal was offered.
async fn kept_after(manager: &str, setup: impl FnOnce(&Path)) -> Option<String> {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    setup(&home);
    let mock = ok_lsof_mock().on(
        "rustup",
        &["toolchain", "list"],
        "stable-aarch64-apple-darwin (active, default)\n1.90.0-aarch64-apple-darwin\n",
    );
    let (ctx, mut rx) = ctx_with(&tmp, mock, complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    let rows = drain(&mut rx).await;
    let row = rows
        .iter()
        .find(|f| f.meta_str("manager") == Some(manager))
        .unwrap_or_else(|| panic!("no {manager} row: {rows:?}"));
    assert_eq!(
        row.remedies.is_empty(),
        row.meta_str("kept_because").is_some()
    );
    row.meta_str("kept_because").map(str::to_string)
}

const NVM_COPY: &str = ".nvm/versions/node/v20.1.0";

#[tokio::test]
async fn a_folder_whose_bin_links_elsewhere_is_not_a_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let copy = tmp.path().join(NVM_COPY);
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("tax.csv"), "x").unwrap();
    mk_exe(&tmp.path().join("other/bin/node"));
    symlink(tmp.path().join("other/bin"), copy.join("bin")).unwrap();
    let (ctx, mut rx) = ctx_with(&tmp, ok_lsof_mock(), complete_empty_probes(tmp.path()));
    RuntimesScanner::default().scan(ctx).await.unwrap();
    assert!(drain(&mut rx).await.is_empty());
}

#[tokio::test]
async fn pins_in_hidden_or_deeply_nested_projects_keep_a_runtime() {
    let unused = kept_after("nvm", |home| mk_exe(&home.join(NVM_COPY).join("bin/node"))).await;
    assert_eq!(unused, None, "the copy is removable without a pin");
    for project in ["code/a/b/c/d/e/f/g/h", ".worktrees/app"] {
        let kept = kept_after("nvm", |home| {
            mk_exe(&home.join(NVM_COPY).join("bin/node"));
            std::fs::create_dir_all(home.join(project)).unwrap();
            std::fs::write(home.join(project).join(".nvmrc"), "20.1.0\n").unwrap();
        })
        .await;
        assert!(kept.is_some_and(|k| k.contains("20.1.0")), "{project}");
    }
}

#[tokio::test]
async fn every_exact_pin_counts_in_a_hidden_project() {
    let mise = "[tools]\nnode = \"20.1.0\"\n";
    for (manager, copy, file, text) in [
        ("nvm", NVM_COPY, ".NVMRC", "20.1.0"),
        (
            "nvm",
            NVM_COPY,
            "package.json",
            r#"{"volta":{"node":"20.1.0"}}"#,
        ),
        ("nvm", NVM_COPY, ".config/mise/config.toml", mise),
        ("nvm", NVM_COPY, ".config/mise/conf.d/node.toml", mise),
        ("nvm", NVM_COPY, ".config/mise.toml", mise),
        ("nvm", NVM_COPY, ".mise/config.toml", mise),
        (
            "mise",
            ".local/share/mise/installs/bun/1.1.20",
            "package.json",
            r#"{"packageManager":"bun@1.1.20"}"#,
        ),
    ] {
        let kept = kept_after(manager, |home| {
            let command = if manager == "mise" {
                "bin/bun"
            } else {
                "bin/node"
            };
            mk_exe(&home.join(copy).join(command));
            let pin = home.join(".worktrees/app").join(file);
            std::fs::create_dir_all(pin.parent().unwrap()).unwrap();
            std::fs::write(&pin, text).unwrap();
            if file == ".NVMRC" && !pin.with_file_name(".nvmrc").exists() {
                // A case-sensitive disk, where nvm ignores this name too.
                std::fs::rename(&pin, pin.with_file_name(".nvmrc")).unwrap();
            }
        })
        .await;
        assert!(
            kept.as_ref()
                .is_some_and(|k| k.contains("pinned by project app")),
            "{file}: {kept:?}"
        );
    }
}

#[tokio::test]
async fn an_unreadable_package_file_in_a_hidden_project_keeps_node() {
    let kept = kept_after("nvm", |home| {
        mk_exe(&home.join(NVM_COPY).join("bin/node"));
        let file = home.join(".worktrees/app/package.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "{}").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    })
    .await;
    assert!(kept.is_some_and(|k| k.contains("could not read")));
}

#[tokio::test]
async fn a_long_volta_extends_chain_keeps_a_runtime() {
    let kept = kept_after("volta", |home| {
        mk_exe(&home.join(".volta/tools/image/node/20.1.0/bin/node"));
        let app = home.join("code/app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"volta":{"extends":"./1.json"}}"#,
        )
        .unwrap();
        for i in 1..6 {
            let next = format!(r#"{{"volta":{{"extends":"./{}.json"}}}}"#, i + 1);
            std::fs::write(app.join(format!("{i}.json")), next).unwrap();
        }
        std::fs::write(app.join("6.json"), r#"{"volta":{"node":"20.1.0"}}"#).unwrap();
    })
    .await;
    assert!(kept.is_some_and(|k| k.contains("volta.extends")));
}

#[tokio::test]
async fn a_rust_toolchain_path_pin_keeps_that_toolchain() {
    for (file, comment) in [
        ("rust-toolchain.toml", ""),
        ("rust-toolchain", "# Pinned for reproducible builds\n"),
    ] {
        let kept = kept_after("rustup", |home| {
            let toolchain = home.join(".rustup/toolchains/1.90.0-aarch64-apple-darwin");
            mk_exe(&toolchain.join("bin/rustc"));
            std::fs::write(
                home.join(".rustup/settings.toml"),
                "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
            )
            .unwrap();
            let app = home.join("code/app");
            std::fs::create_dir_all(&app).unwrap();
            std::fs::write(
                app.join(file),
                format!("{comment}[toolchain]\npath = \"{}\"\n", toolchain.display()),
            )
            .unwrap();
        })
        .await;
        assert!(
            kept.is_some_and(|k| k.contains("pinned by project app")),
            "{file}"
        );
    }
}

#[tokio::test]
async fn a_pipe_in_place_of_a_pin_file_keeps_a_runtime_without_waiting() {
    let started = std::time::Instant::now();
    let kept = kept_after("nvm", |home| {
        mk_exe(&home.join(NVM_COPY).join("bin/node"));
        let app = home.join("code/app");
        std::fs::create_dir_all(&app).unwrap();
        let pipe = std::ffi::CString::new(app.join(".nvmrc").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    })
    .await;
    assert!(kept.is_some_and(|k| k.contains("not a regular file")));
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
}

#[tokio::test]
async fn a_launchd_job_naming_the_runtime_another_way_keeps_it() {
    for spelled in [
        ".NVM/versions/node/v20.1.0/bin/node",
        ".nvm/versions/../versions/node/v20.1.0/bin/node",
    ] {
        let kept = kept_after("nvm", |home| {
            mk_exe(&home.join(NVM_COPY).join("bin/node"));
            if !home.join(spelled).exists() {
                return; // A case-sensitive disk: nothing to spell differently.
            }
            let agents = home.join("Library/LaunchAgents");
            std::fs::create_dir_all(&agents).unwrap();
            let mut job = plist::Dictionary::new();
            let program = home.join(spelled).to_string_lossy().into_owned();
            job.insert("Program".into(), program.into());
            plist::Value::Dictionary(job)
                .to_file_binary(agents.join("job.plist"))
                .unwrap();
        })
        .await;
        assert!(kept.is_some_and(|k| k.contains("launchd job")), "{spelled}");
    }
}

#[test]
fn toolchain_names_may_hold_any_characters() {
    assert!(!super::discover::is_valid_version_name(
        "rustup",
        "nightly-123456789é"
    ));
    rust_spec_matches("nightly-123456789é", "nightly-123456789é1");
}

#[derive(Clone, Copy)]
struct SampleCopy {
    manager: &'static str,
    runtime: &'static str,
    raw_tool: &'static str,
    command: &'static str,
    version: &'static str,
    copy_rel: &'static str,
    exe_rel: &'static str,
}

struct PinSample {
    label: &'static str,
    file_name: &'static str,
    copy: SampleCopy,
    valid: &'static str,
    malformed: &'static str,
}

const SAMPLE_NODE: SampleCopy = SampleCopy {
    manager: "nvm",
    runtime: "node",
    raw_tool: "node",
    command: "node",
    version: "v20.1.0",
    copy_rel: ".nvm/versions/node/v20.1.0",
    exe_rel: "bin/node",
};
const SAMPLE_PYTHON: SampleCopy = SampleCopy {
    manager: "pyenv",
    runtime: "python",
    raw_tool: "python",
    command: "python3",
    version: "3.12.2",
    copy_rel: ".pyenv/versions/3.12.2",
    exe_rel: "bin/python3",
};
const SAMPLE_RUBY: SampleCopy = SampleCopy {
    manager: "asdf",
    runtime: "ruby",
    raw_tool: "ruby",
    command: "ruby",
    version: "3.3.4",
    copy_rel: ".asdf/installs/ruby/3.3.4",
    exe_rel: "bin/ruby",
};
const SAMPLE_BUN: SampleCopy = SampleCopy {
    manager: "mise",
    runtime: "bun",
    raw_tool: "bun",
    command: "bun",
    version: "1.1.20",
    copy_rel: ".local/share/mise/installs/bun/1.1.20",
    exe_rel: "bin/bun",
};
const SAMPLE_GO: SampleCopy = SampleCopy {
    manager: "mise",
    runtime: "go",
    raw_tool: "go",
    command: "go",
    version: "1.23.4",
    copy_rel: ".local/share/mise/installs/go/1.23.4",
    exe_rel: "bin/go",
};
const SAMPLE_JAVA: SampleCopy = SampleCopy {
    manager: "mise",
    runtime: "java",
    raw_tool: "java",
    command: "java",
    version: "21.0.2",
    copy_rel: ".local/share/mise/installs/java/21.0.2",
    exe_rel: "bin/java",
};
const SAMPLE_RUST: SampleCopy = SampleCopy {
    manager: "rustup",
    runtime: "rust",
    raw_tool: "rustc",
    command: "rustc",
    version: "1.90.0-aarch64-apple-darwin",
    copy_rel: ".rustup/toolchains/1.90.0-aarch64-apple-darwin",
    exe_rel: "bin/rustc",
};

fn setup_sample_copy(home: &Path, copy: SampleCopy) -> MockCommandRunner {
    let root = home.join(copy.copy_rel);
    let exe = root.join(copy.exe_rel);
    mk_exe(&exe);
    let mut mock = ok_lsof_mock();
    if copy.manager == "mise" {
        let spec = format!("{}@{}", copy.raw_tool, copy.version);
        mock = mock.on("mise", &["where", &spec], &format!("{}\n", root.display()));
    } else if copy.manager == "rustup" {
        mk_exe(&home.join(".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc"));
        std::fs::write(
            home.join(".rustup/settings.toml"),
            "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
        )
        .unwrap();
        mock = mock
            .on(
                "rustup",
                &["toolchain", "list"],
                &format!(
                    "stable-aarch64-apple-darwin (active, default)\n{}\n",
                    copy.version
                ),
            )
            .on(
                "rustup",
                &["which", "rustc", "--toolchain", copy.version],
                &format!("{}\n", exe.display()),
            );
    }
    mock
}

/// Scan `home` through the production `DirTree` + `ScanBus` path and return
/// why `copy` was kept, or `None` when removal was offered.
async fn kept_with_bus(home: &Path, copy: SampleCopy, mock: MockCommandRunner) -> Option<String> {
    let res = crate::scan::walk::walk(
        home,
        crate::scan::walk::WalkOptions::default(),
        &crate::scan::walk::NoVisitor,
        None,
        &|| false,
    );
    let tree = Arc::new(crate::scan::walk::DirTree::from_result(
        home.to_path_buf(),
        res,
        std::time::Instant::now(),
    ));
    let bus = bus_with_tree(tree);
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let mut cfg = Config::default();
    cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
    let paths = Paths::from_home(home);
    paths
        .shell_probes
        .set(Arc::new(complete_empty_probes(home)))
        .unwrap();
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
    RuntimesScanner::with_bus(bus).scan(ctx).await.unwrap();
    let rows = drain(&mut rx).await;
    let row = rows
        .iter()
        .find(|f| {
            f.meta_str("manager") == Some(copy.manager)
                && f.meta_str("runtime") == Some(copy.runtime)
                && f.meta_str("version") == Some(copy.version)
        })
        .unwrap_or_else(|| {
            panic!(
                "missing {} {} {} in {rows:?}",
                copy.manager, copy.runtime, copy.version
            )
        });
    assert_eq!(
        row.remedies.is_empty(),
        row.meta_str("kept_because").is_some()
    );
    row.meta_str("kept_because").map(str::to_string)
}

#[tokio::test]
async fn every_pin_source_keeps_runtime_across_all_paths_and_errors() {
    use super::pins::PIN_SOURCES;

    const MISE_VALID: &str = "[tools]\nnode = \"20.1.0\"\n";
    const MISE_BAD: &str = "[tools\nnode = ";
    const SAMPLES: &[PinSample] = &[
        PinSample {
            label: ".nvmrc",
            file_name: ".nvmrc",
            copy: SAMPLE_NODE,
            valid: "20.1.0\n",
            malformed: "bad=value\n",
        },
        PinSample {
            label: ".node-version",
            file_name: ".node-version",
            copy: SAMPLE_NODE,
            valid: "20.1.0\n",
            malformed: "20.1.0 unexpected\n",
        },
        PinSample {
            label: ".python-version",
            file_name: ".python-version",
            copy: SAMPLE_PYTHON,
            valid: "3.12.2\n",
            malformed: "# comment only\n",
        },
        PinSample {
            label: ".python-versions",
            file_name: ".python-versions",
            copy: SAMPLE_PYTHON,
            valid: "3.11.9\n3.12.2\n",
            malformed: "   \n",
        },
        PinSample {
            label: ".ruby-version",
            file_name: ".ruby-version",
            copy: SAMPLE_RUBY,
            valid: "3.3.4\n",
            malformed: "",
        },
        PinSample {
            label: ".bun-version",
            file_name: ".bun-version",
            copy: SAMPLE_BUN,
            valid: "1.1.20\n",
            malformed: "1.1.20 extra\n",
        },
        PinSample {
            label: ".go-version",
            file_name: ".go-version",
            copy: SAMPLE_GO,
            valid: "1.23.4\n",
            malformed: "",
        },
        PinSample {
            label: ".java-version",
            file_name: ".java-version",
            copy: SAMPLE_JAVA,
            valid: "21.0.2\n",
            malformed: "21 extra\n",
        },
        PinSample {
            label: ".tool-versions",
            file_name: ".tool-versions",
            copy: SAMPLE_NODE,
            valid: "nodejs 20.1.0\n",
            malformed: "nodejs\n",
        },
        PinSample {
            label: "mise.toml",
            file_name: "mise.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".mise.toml",
            file_name: ".mise.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: "tools = \"not-a-table\"\n",
        },
        PinSample {
            label: "mise.*.toml",
            file_name: "mise.dev.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".mise.*.toml",
            file_name: ".mise.local.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".config/mise.toml",
            file_name: "mise.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".config/mise.*.toml",
            file_name: "mise.staging.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".config/mise/config.toml",
            file_name: "config.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".config/mise/config.*.toml",
            file_name: "config.local.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".config/mise/conf.d/*.toml",
            file_name: "node.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".mise/config.toml",
            file_name: "config.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".mise/config.*.toml",
            file_name: "config.prod.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: ".mise/conf.d/*.toml",
            file_name: "node.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: "mise/config.toml",
            file_name: "config.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: "mise/config.*.toml",
            file_name: "config.local.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: "mise/conf.d/*.toml",
            file_name: "node.toml",
            copy: SAMPLE_NODE,
            valid: MISE_VALID,
            malformed: MISE_BAD,
        },
        PinSample {
            label: "rust-toolchain",
            file_name: "rust-toolchain",
            copy: SAMPLE_RUST,
            valid: "1.90.0\n",
            malformed: "bad toolchain spec\n",
        },
        PinSample {
            label: "rust-toolchain.toml",
            file_name: "rust-toolchain.toml",
            copy: SAMPLE_RUST,
            valid: "[toolchain]\nchannel = \"1.90\"\n",
            malformed: "[toolchain]\nprofile = \"minimal\"\n",
        },
        PinSample {
            label: "package.json",
            file_name: "package.json",
            copy: SAMPLE_NODE,
            valid: r#"{"volta":{"node":"20.1.0"}}"#,
            malformed: "{broken",
        },
    ];

    // Fail immediately if any table entry lacks a sample or any sample is orphaned.
    for source in PIN_SOURCES {
        let sample = SAMPLES
            .iter()
            .find(|s| s.label == source.label)
            .unwrap_or_else(|| panic!("PIN_SOURCES entry `{}` has no test sample", source.label));
        assert!(
            source.pattern.matches(sample.file_name.as_bytes()),
            "sample `{}` does not match PIN_SOURCES entry `{}`",
            sample.file_name,
            source.label
        );
    }
    assert_eq!(
        SAMPLES.len(),
        PIN_SOURCES.len(),
        "SAMPLES must cover every PIN_SOURCES entry 1-to-1"
    );

    // Baseline: without any pin file, each sample copy is removable.
    for copy in [
        SAMPLE_NODE,
        SAMPLE_PYTHON,
        SAMPLE_RUBY,
        SAMPLE_BUN,
        SAMPLE_GO,
        SAMPLE_JAVA,
        SAMPLE_RUST,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let mock = setup_sample_copy(&home, copy);
        assert_eq!(
            kept_with_bus(&home, copy, mock).await,
            None,
            "baseline {} {} should be removable without a pin",
            copy.manager,
            copy.version
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum Variant {
        Valid,
        Unreadable,
        Malformed,
    }

    let write_variant =
        |project_dir: &Path, subdir: &[&str], sample: &PinSample, variant: Variant| -> PathBuf {
            let mut dir = project_dir.to_path_buf();
            for comp in subdir {
                dir.push(comp);
            }
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join(sample.file_name);
            match variant {
                Variant::Valid => std::fs::write(&file, sample.valid).unwrap(),
                Variant::Malformed => std::fs::write(&file, sample.malformed).unwrap(),
                Variant::Unreadable => {
                    std::fs::write(&file, sample.valid).unwrap();
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                }
            }
            file
        };

    for source in PIN_SOURCES {
        let sample = SAMPLES.iter().find(|s| s.label == source.label).unwrap();
        for variant in [Variant::Valid, Variant::Unreadable, Variant::Malformed] {
            // Situations 1-3: searched project, hidden folder, deeper than max_depth (6).
            for (situation, rel_project) in [
                ("searched", "code/app"),
                ("hidden", ".worktrees/app"),
                ("deep", "code/a/b/c/d/e/f/g/h"),
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let home = tmp.path().canonicalize().unwrap();
                let mock = setup_sample_copy(&home, sample.copy);
                let file = write_variant(&home.join(rel_project), source.subdir, sample, variant);
                let kept = kept_with_bus(&home, sample.copy, mock).await;
                if matches!(variant, Variant::Unreadable) {
                    let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644));
                }
                assert!(
                    kept.is_some(),
                    "{} ({variant:?}, {situation}) must keep {} {}",
                    source.label,
                    sample.copy.manager,
                    sample.copy.version
                );
            }

            // Situation 4: cleanup recheck (passes before file is added, refuses after).
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            let proj = home.join("code/app");
            std::fs::create_dir_all(&proj).unwrap();
            let mock_before = setup_sample_copy(&home, sample.copy);
            let target = super::RuntimeGuardTarget {
                root: home.join(sample.copy.copy_rel),
                command: sample.copy.command.into(),
                manager: Some(sample.copy.manager.into()),
                runtime: Some(sample.copy.runtime.into()),
                raw_tool: Some(sample.copy.raw_tool.into()),
                version: Some(sample.copy.version.into()),
                aliases: Vec::new(),
                checked_projects: vec![proj.clone()],
            };
            let probes = complete_empty_probes(&home);
            let paths = Paths::from_home(&home);
            let mut cfg = Config::default();
            cfg.tools.homebrew_prefix = Some(home.join("homebrew").display().to_string());
            let env = super::discover::ManagerEnv::default();
            let token = tokio_util::sync::CancellationToken::new();
            let in_use = usage::InUse::default();

            let before = super::still_unused_with_env(
                &target,
                Ok(&in_use),
                &probes,
                &paths,
                &cfg.tools,
                &mock_before,
                &token,
                &env,
            )
            .await;
            assert!(
                before.is_ok(),
                "{} ({variant:?}, cleanup baseline) should allow removal before pin: {before:?}",
                source.label
            );

            let file = write_variant(&proj, source.subdir, sample, variant);
            let mock_after = setup_sample_copy(&home, sample.copy);
            let after = super::still_unused_with_env(
                &target,
                Ok(&in_use),
                &probes,
                &paths,
                &cfg.tools,
                &mock_after,
                &token,
                &env,
            )
            .await;
            if matches!(variant, Variant::Unreadable) {
                let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644));
            }
            assert!(
                after.is_err(),
                "{} ({variant:?}, cleanup) must refuse removal after pin is present",
                source.label
            );
        }
    }
}

#[tokio::test]
async fn package_json_ranges_only_count_in_searched_projects_while_corepack_and_globals_always_count(
) {
    // `engines` and `devEngines` count in searched projects, not in hidden or deep folders.
    for pkg in [
        r#"{"engines":{"node":"20.x"}}"#,
        r#"{"devEngines":{"runtime":{"name":"node","version":"20.x"}}}"#,
    ] {
        for (rel, expect_kept) in [
            ("code/app", true),
            (".worktrees/app", false),
            ("code/a/b/c/d/e/f/g/h", false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            let mock = setup_sample_copy(&home, SAMPLE_NODE);
            let proj = home.join(rel);
            std::fs::create_dir_all(&proj).unwrap();
            std::fs::write(proj.join("package.json"), pkg).unwrap();
            let kept = kept_with_bus(&home, SAMPLE_NODE, mock).await;
            assert_eq!(kept.is_some(), expect_kept, "{pkg} in {rel}: got {kept:?}");
        }
    }

    // Corepack `packageManager` with integrity hash keeps mise-managed pnpm everywhere.
    let pnpm_copy = SampleCopy {
        manager: "mise",
        runtime: "pnpm",
        raw_tool: "pnpm",
        command: "pnpm",
        version: "10.30.0",
        copy_rel: ".local/share/mise/installs/pnpm/10.30.0",
        exe_rel: "bin/pnpm",
    };
    for rel in ["code/app", ".worktrees/app", "code/a/b/c/d/e/f/g/h"] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let mock = setup_sample_copy(&home, pnpm_copy);
        let proj = home.join(rel);
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("package.json"),
            r#"{"packageManager":"pnpm@10.30.0+sha512.abcdef"}"#,
        )
        .unwrap();
        let kept = kept_with_bus(&home, pnpm_copy, mock).await;
        assert!(kept.is_some(), "packageManager pnpm in {rel}: {kept:?}");
    }

    // Global defaults: `uv python pin --global` (~/.config/uv/.python-version)
    // and mise global config.override.toml / conf.d/*.toml.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let mock = setup_sample_copy(&home, SAMPLE_PYTHON);
    std::fs::create_dir_all(home.join(".config/uv")).unwrap();
    std::fs::write(home.join(".config/uv/.python-version"), "3.12.2\n").unwrap();
    let kept = kept_with_bus(&home, SAMPLE_PYTHON, mock).await;
    assert!(kept.is_some(), "uv global .python-version must keep python");

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let mock = setup_sample_copy(&home, SAMPLE_NODE);
    std::fs::create_dir_all(home.join(".config/mise")).unwrap();
    std::fs::write(
        home.join(".config/mise/config.override.toml"),
        "[tools]\nnode = \"20.1.0\"\n",
    )
    .unwrap();
    let kept = kept_with_bus(&home, SAMPLE_NODE, mock).await;
    assert!(kept.is_some(), "mise config.override.toml must keep node");
}
