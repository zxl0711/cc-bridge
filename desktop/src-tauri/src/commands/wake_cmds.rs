//! Explicit UI-only Wake actions. Never register these as MCP tools.
use std::{path::Path, sync::Arc, time::Duration};
use russh::keys::{Algorithm, PublicKey};
use serde::Serialize;
use tauri::State;
use crate::state::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeDevice {
    key_path: String,
    public_key: String,
}

async fn generate_device(data_dir: &Path) -> Result<WakeDevice, String> {
    let ssh = super::ssh_cmds::detect_ssh_async().await?;
    let keygen = ssh.with_file_name(if cfg!(windows) {
        "ssh-keygen.exe"
    } else {
        "ssh-keygen"
    });
    let dir = data_dir
        .join("wake-devices")
        .join(uuid::Uuid::new_v4().to_string());
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).map_err(|_| "无法创建本机设备密钥目录")?;
    let path = dir.join("id_ed25519");
    let mut command = tokio::process::Command::new(keygen);
    command.args(["-q", "-t", "ed25519", "-N", "", "-C", "cc-bridge-device", "-f"])
        .arg(&path).stdin(std::process::Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let result = async {
        let output = tokio::time::timeout(Duration::from_secs(15), command.output()).await
            .map_err(|_| "生成设备密钥超时")?.map_err(|_| "无法启动 ssh-keygen")?;
        if !output.status.success() { return Err("生成设备密钥失败".into()); }
        let public_key = tokio::fs::read_to_string(path.with_extension("pub")).await
            .map_err(|_| "无法读取设备公钥")?;
        let key = PublicKey::from_openssh(public_key.trim()).map_err(|_| "设备公钥格式错误")?;
        if key.algorithm() != Algorithm::Ed25519 { return Err("设备公钥不是 Ed25519".into()); }
        let key_path = path.to_str().ok_or("设备密钥路径不是 UTF-8")?.to_owned();
        Ok(WakeDevice { key_path, public_key: public_key.trim().to_owned() })
    }.await;
    if result.is_err() {
        // The directory is newly generated for this request; no existing keys are replaced.
        let _ = std::fs::remove_dir_all(&dir);
    }
    result
}

#[tauri::command]
pub async fn ssh_wake_generate_device(state: State<'_, Arc<AppState>>) -> Result<WakeDevice, String> {
    if !state.config.read().await.ssh_enabled {
        return Err("请先启用 SSH 连接功能".into());
    }
    generate_device(&state.data_dir).await
}

/// User explicitly requests preparation of one saved workspace before opening
/// Claude Code or the managed MCP setup. Background probes never call this.
#[tauri::command]
pub async fn ssh_wake_prepare(
    state: State<'_, Arc<AppState>>,
    connection_id: String,
) -> Result<(), String> {
    if !state.config.read().await.ssh_enabled {
        return Err("请先启用 SSH 连接功能".into());
    }
    super::ssh_cmds::resolve_link(&state, &connection_id, crate::wake::Intent::Connect, None).await?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn device_generation_is_local_and_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let a = generate_device(dir.path()).await.unwrap();
        let b = generate_device(dir.path()).await.unwrap();
        assert_ne!(a.key_path, b.key_path);
        assert_ne!(a.public_key, b.public_key);
        assert!(a.public_key.starts_with("ssh-ed25519 "));
        let permissions = std::fs::metadata(&a.key_path).unwrap().permissions().mode();
        assert_eq!(permissions & 0o077, 0);
    }
}
