mod app;
mod fmt;
mod squarify;
mod store;
mod theme;
mod views;

use std::path::PathBuf;
use std::rc::Rc;

use gpui::{
    point, px, size, App, AppContext, Application, Bounds, TaskExt, TitlebarOptions, WindowBounds,
    WindowOptions,
};
use gpui_platform_macos::MacPlatform;

use crate::app::MacAuditApp;
use crate::store::{AppOptions, AuditStore};

fn parse_args() -> Result<Option<AppOptions>, String> {
    let mut opts = AppOptions {
        home_override: None,
        initial_root: None,
        config_path: None,
        fake: std::env::var("MACAUDIT_FAKE")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        offline: false,
        rm_mode: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("MacAudit {}", env!("MACAUDIT_VERSION"));
                return Ok(None);
            }
            "--help" | "-h" => {
                println!(
                    "MacAudit {}\n\nUsage: MacAudit [OPTIONS]\n\nOptions:\n  --root <PATH>    Initial folder to explore\n  --home <PATH>    Override HOME directory\n  --config <PATH>  Path to config TOML\n  --fake           Run with deterministic synthetic data (no disk changes)\n  --offline        Disable optional network enrichment\n  --rm             Use permanent deletion instead of Trash\n  -V, --version    Print version\n  -h, --help       Print help",
                    env!("MACAUDIT_VERSION")
                );
                return Ok(None);
            }
            "--fake" => opts.fake = true,
            "--offline" => opts.offline = true,
            "--rm" => opts.rm_mode = true,
            "--root" => {
                let p = args.next().ok_or("--root requires a path")?;
                opts.initial_root = Some(PathBuf::from(p));
            }
            "--home" => {
                let p = args.next().ok_or("--home requires a path")?;
                opts.home_override = Some(PathBuf::from(p));
            }
            "--config" => {
                let p = args.next().ok_or("--config requires a path")?;
                opts.config_path = Some(PathBuf::from(p));
            }
            // macOS LaunchServices passes -psn_... when launched from Finder.
            other if other.starts_with("-psn_") => {}
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    Ok(Some(opts))
}

fn main() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }

    let opts = match parse_args() {
        Ok(Some(opts)) => opts,
        Ok(None) => return,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    // Adopt the user's login-shell PATH before creating worker threads so
    // Finder-launched runs can spawn Homebrew, nvm/mise/pnpm, docker, etc.
    // Fake and explicit --home runs stay pinned to the caller's environment.
    if !opts.fake && opts.home_override.is_none() {
        if let Ok(paths) = macaudit::config::Paths::resolve() {
            let _ = paths.adopt_login_shell_path();
        }
    }

    let store = match AuditStore::new(opts) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to initialize MacAudit: {err:#}");
            std::process::exit(1);
        }
    };

    Application::with_platform(Rc::new(MacPlatform::new(false))).run(move |cx: &mut App| {
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1360.0), px(860.0)), cx);
        let window_opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("MacAudit".into()),
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.0), px(14.0))),
            }),
            window_min_size: Some(size(px(960.0), px(620.0))),
            ..Default::default()
        };
        cx.open_window(window_opts, |_, cx| {
            cx.new(|cx| MacAuditApp::new(store, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
