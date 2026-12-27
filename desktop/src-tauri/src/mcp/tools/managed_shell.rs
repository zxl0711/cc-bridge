//! Local approval + OS sandbox for managed workspaces. Never fall back to an
//! unrestricted process when the OS or approval UI is unavailable.
use super::{AppState, RunCommandArgs, Value};
use std::sync::Arc;

#[cfg(not(all(target_os = "macos", feature = "notifications")))]
pub(super) async fn run(_args: RunCommandArgs, _state: &Arc<AppState>) -> Result<Value, String> {
    Err("Managed local command execution requires a supported OS sandbox and local approval UI".into())
}

#[cfg(any(all(target_os = "macos", feature = "notifications"), test))]
fn quoted(path: &std::path::Path) -> Result<String, String> {
    let s = path.to_str().ok_or("Non-UTF-8 sandbox path")?;
    if s.chars().any(char::is_control) {
        return Err("Invalid sandbox path".into());
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

#[cfg(any(all(target_os = "macos", feature = "notifications"), test))]
fn profile(root: &std::path::Path, temp: &std::path::Path) -> Result<String, String> {
    let root = quoted(root)?;
    let temp = quoted(temp)?;
    // No network, GUI, Mach services, or inherited access to user credentials.
    // dyld opens "/" itself at startup and aborts (SIGABRT) if that is denied; the
    // literal rule exposes only top-level names, not the contents of any subdirectory.
    // Limit writes to the chosen project and a fresh private scratch directory.
    Ok(format!(r#"(version 1)
(deny default)
(allow process-fork)
(allow sysctl-read)
(allow file-read-metadata (literal "/") (literal "/private") (literal "/private/var")
    (literal "/Users") (literal "/Volumes") (literal "/opt") (literal "/usr"))
(allow file-read-data (literal "/"))
(allow file-read* (subpath "/System") (subpath "/usr/bin") (subpath "/usr/lib")
    (subpath "/usr/libexec") (subpath "/usr/share") (subpath "/bin") (subpath "/sbin")
    (subpath "/Library/Developer/CommandLineTools")
    (subpath "/opt/homebrew/bin") (subpath "/opt/homebrew/Cellar")
    (subpath "/opt/homebrew/lib") (subpath "/opt/homebrew/opt")
    (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom")
    (literal "/dev/random") (literal "/private/etc/localtime"))
(allow process-exec (subpath "/System") (subpath "/usr/bin") (subpath "/usr/libexec")
    (subpath "/bin") (subpath "/sbin") (subpath "/Library/Developer/CommandLineTools")
    (subpath "/opt/homebrew/bin") (subpath "/opt/homebrew/Cellar")
    (subpath "/opt/homebrew/opt") (subpath {root}) (subpath {temp}))
(allow file-read* file-write* (subpath {root}) (subpath {temp}))
(allow file-write* (literal "/dev/null"))
(deny network*)
"#))
}

#[cfg(all(target_os = "macos", feature = "notifications"))]
pub(super) async fn run(args: RunCommandArgs, state: &Arc<AppState>) -> Result<Value, String> {
    use super::*;
    use std::path::Path;
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
    // Environment/session state could hide the real invocation from approval.
    if args.session_id.is_some() || args.env.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err("Managed commands require an explicit cwd and do not accept session or environment overrides".into());
    }
    if args.command.is_empty() || args.command.len() > 2048 || args.command.chars().any(|c|
        c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
        return Err("Command is too long or contains control characters; use a project script instead".into());
    }
    if !Path::new("/usr/bin/sandbox-exec").is_file() {
        return Err("macOS sandbox-exec is unavailable; command refused".into());
    }
    let cwd = args.cwd.as_deref().ok_or("Managed commands require an absolute cwd")?;
    if !Path::new(cwd).is_absolute() {
        return Err("Managed commands require an absolute cwd".into());
    }
    let cfg = state.config.read().await;
    if cfg.host != "127.0.0.1" || !cfg.whitelist_enabled || !cfg.shell_enabled ||
        cfg.readonly_mode || !cfg.exclude_patterns.is_empty() {
        return Err("Managed commands require loopback, whitelist, shell enabled, writable mode and no exclusion patterns (sandbox cannot enforce globs)".into());
    }
    security::path::validate_managed_roots(&cfg.allowed_roots, &state.data_dir,
        cfg.ssh_connections.iter().map(|c| c.key_path.clone()))?;
    let roots = cfg.allowed_roots.clone();
    let resolved = security::path::resolve_safe_path(cwd, &roots, &[], true)?;
    if !resolved.is_dir() { return Err("cwd is not a directory".into()); }
    let root = security::path::canonicalize_roots(&roots).into_iter()
        .filter(|p| resolved.starts_with(p)).max_by_key(|p| p.components().count())
        .ok_or("No authorized project root")?;
    let allowlist = cfg.command_allowlist_enabled.then(|| cfg.command_allowlist.clone());
    validate_command_policy(&args.command, ShellType::Bash, allowlist.as_deref())?;
    drop(cfg);

    // Only one outstanding prompt; a dropped request cannot spawn a command.
    static APPROVAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let approval = APPROVAL.try_lock().map_err(|_| "A local approval is already pending")?;
    let app = state.app_handle.lock().map_err(|_| "Approval UI unavailable")?
        .clone().ok_or("Approval UI unavailable")?;
    let message = format!("Allow this local command once?\n\nProject: {}\nWorking directory: {}\n\nCommand: {}\n\nNetwork disabled; restricted to this project and temporary files.",
        root.display(), resolved.display(), args.command);
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog().message(message).title("CC Bridge — local command approval")
        .buttons(MessageDialogButtons::OkCancelCustom("Allow once".into(), "Deny".into()))
        .show(move |approved| { drop(approval); let _ = tx.send(approved); });
    if !tokio::time::timeout(Duration::from_secs(40), rx).await
        .ok().and_then(Result::ok).unwrap_or(false) {
        return Err("Local command not approved".into());
    }

    // Recheck the security policy after approval, before spawning.
    let cfg = state.config.read().await;
    if cfg.host != "127.0.0.1" || !cfg.whitelist_enabled || !cfg.shell_enabled ||
        cfg.readonly_mode || !cfg.exclude_patterns.is_empty() || cfg.allowed_roots != roots ||
        cfg.command_allowlist_enabled.then(|| cfg.command_allowlist.clone()) != allowlist ||
        !state.requires_remote_mcp_policy(&cfg) ||
        security::path::resolve_safe_path(cwd, &roots, &[], true)? != resolved ||
        !security::path::canonicalize_roots(&roots).contains(&root) {
        return Err("Project permissions changed; request approval again".into());
    }
    security::path::validate_managed_roots(&cfg.allowed_roots, &state.data_dir,
        cfg.ssh_connections.iter().map(|c| c.key_path.clone()))?;
    let operations = state.remote_mcp_operations.clone().try_write_owned()
        .map_err(|_| "Another command or file operation is active; try again")?;
    state.evict_finished_commands(false).await;
    if state.running_commands.len() >= MAX_CONCURRENT_BACKGROUND {
        state.evict_finished_commands(true).await;
    }
    if state.running_commands.len() >= MAX_CONCURRENT_BACKGROUND {
        return Err("Too many local commands; wait or stop an existing command".into());
    }
    let temp = tempfile::Builder::new().prefix("cc-bridge-command-").tempdir()
        .map_err(|e| format!("Cannot create isolated temporary directory: {e}"))?;
    let temp_path = std::fs::canonicalize(temp.path()).map_err(|e| e.to_string())?;
    let profile = profile(&root, &temp_path)?;
    let mut command = CommandWrap::with_new("/usr/bin/sandbox-exec", |c| {
        c.arg("-p").arg(&profile).arg("/bin/bash").arg("--noprofile").arg("--norc")
            .arg("-c").arg(&args.command).current_dir(&resolved)
            .env_clear().env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin")
            .env("HOME", &temp_path).env("TMPDIR", &temp_path)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    });
    crate::mcp::bridge::spawn::contain_process_tree(&mut command);
    let mut child = command.spawn().map_err(|e| format!("Sandboxed command failed to start: {e}"))?;
    let started_at = Instant::now();
    let pid = child.id();
    let (stdout, stdout_done) = take_reader(child.stdout().take());
    let (stderr, stderr_done) = take_reader(child.stderr().take());
    // Always return a bounded background handle, so approval + execution do not
    // exceed the MCP request lifetime. TempDir is retained by the wait thread.
    let handle = register_background(child, BgPipes { stdout, stderr, stdout_done, stderr_done },
        started_at, args.command, resolved.to_string_lossy().into_owned(), args.description,
        state, cfg.notify_command_complete,
        Some(started_at + Duration::from_millis(args.timeout_ms.clamp(1, 900_000))),
        None, Some(Box::new((temp, operations))));
    Ok(text_result(&json!({"handle": handle, "pid": pid, "running": true})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn profile_escapes_untrusted_path_and_denies_network() {
        let p = profile(Path::new("/tmp/project\"\\x"), Path::new("/tmp/scratch")).unwrap();
        assert!(p.contains(r#"/tmp/project\"\\x"#));
        assert!(p.contains("(deny default)"));
        assert!(p.contains("(deny network*)"));
        assert!(profile(Path::new("/tmp/\nproject"), Path::new("/tmp/scratch")).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_can_write_project_but_cannot_read_or_write_outside() {
        use std::process::Command;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let scratch = temp.path().join("scratch");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&scratch).unwrap();
        let outside = temp.path().join("outside");
        std::fs::write(&outside, "private").unwrap();
        let root = root.canonicalize().unwrap();
        let scratch = scratch.canonicalize().unwrap();
        let outside = outside.canonicalize().unwrap();
        let p = profile(&root, &scratch).unwrap();
        let run = |program: &str, args: &[&str]| {
            Command::new("/usr/bin/sandbox-exec").arg("-p").arg(&p).arg(program)
                .args(args).current_dir(&root).output().unwrap()
        };
        // A denied operation must be a normal non-zero exit. A signal means the program
        // never started, which would make every "cannot" assertion pass vacuously.
        let denied = |program: &str, args: &[&str]| {
            let out = run(program, args);
            assert!(out.status.code().is_some(), "{program} did not start: {out:?}");
            !out.status.success()
        };
        let out = run("/bin/bash", &["-c", "echo ok > allowed.txt"]);
        assert!(out.status.success(), "{out:?}");
        let out = run("/bin/cat", &["allowed.txt"]);
        assert!(out.status.success() && out.stdout == b"ok\n", "{out:?}");
        assert!(denied("/bin/cat", &[outside.to_str().unwrap()]));
        assert!(denied("/usr/bin/touch", &[outside.to_str().unwrap()]));
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        assert!(denied("/bin/cat", &["link"]));
        assert_eq!(std::fs::read_to_string(outside).unwrap(), "private");
    }
}
