//! Strict SSH trust for a Wake workspace. The discovered IP is not an
//! identity: the administrator's pinned public key is. Keep this independent
//! of OpenSSH's user/system config and ordinary SSH TOFU behaviour.
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use russh::keys::ssh_key::PublicKey;
use sha2::{Digest, Sha256};

use crate::wake::WakeConfig;

#[derive(Clone, Debug)]
pub struct SshPin {
    alias: String,
    known_hosts: PathBuf,
    key: PublicKey,
    strict_args: Vec<String>,
}

fn digest(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn config_path(path: &Path) -> Result<String, String> {
    let text = path.to_str().ok_or("Wake SSH 信任文件路径不是 UTF-8")?;
    #[cfg(windows)]
    let text = text.strip_prefix(r"\\?\").unwrap_or(text).replace('\\', "/");
    #[cfg(not(windows))]
    let text = text.to_owned();
    // OpenSSH expands %, ~ and environment references even when quoted.
    // Reject syntax that could redirect the actual known_hosts file.
    if !path.is_absolute() || text.contains(['\r', '\n', '\0', '"', '%', '$', '\\']) {
        return Err("Wake SSH 信任文件路径含不支持的字符".into());
    }
    Ok(format!("\"{text}\""))
}

impl SshPin {
    /// Prepare a private, immutable-for-this-pin known_hosts file. This uses
    /// only the configured trusted public key, never the endpoint's key.
    pub fn prepare(data_dir: &Path, config: &WakeConfig) -> Result<Self, String> {
        let (origin, key) = config.validated_pin()?;
        let alias = format!("cc-bridge-wake-{}", digest(&format!("{origin}\n{}", config.workspace_id)));
        let encoded = key.to_openssh().map_err(|_| "Wake 主机公钥编码失败")?;
        // Drop comments: only canonical algorithm + public key are trusted.
        let first_two = encoded.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        let line = format!("{alias} {first_two}\n");
        let directory = data_dir.join("wake-known-hosts");
        fs::create_dir_all(&directory).map_err(|_| "无法创建 Wake SSH 信任目录")?;
        let info = fs::symlink_metadata(&directory).map_err(|_| "无法检查 Wake SSH 信任目录")?;
        if !info.file_type().is_dir() {
            return Err("Wake SSH 信任目录不是普通目录".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| "无法保护 Wake SSH 信任目录")?;
        }
        let known_hosts = directory.join(format!("{}.known_hosts", digest(&line)));
        let quoted_hosts = config_path(&known_hosts)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&known_hosts) {
            Ok(mut file) => {
                file.write_all(line.as_bytes()).and_then(|()| file.sync_all())
                    .map_err(|_| "无法写入 Wake SSH 信任文件")?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let info = fs::symlink_metadata(&known_hosts).map_err(|_| "无法检查 Wake SSH 信任文件")?;
                if !info.file_type().is_file() || info.len() != line.len() as u64 {
                    return Err("Wake SSH 信任文件异常，请联系管理员核验".into());
                }
                let existing = fs::read(&known_hosts).map_err(|_| "无法读取 Wake SSH 信任文件")?;
                if existing != line.as_bytes() {
                    return Err("Wake SSH 信任文件被修改，请联系管理员核验".into());
                }
            }
            Err(_) => return Err("无法创建 Wake SSH 信任文件".into()),
        }
        let strict_args = strict_args(&alias, quoted_hosts);
        Ok(Self { alias, known_hosts, key, strict_args })
    }

    pub fn verify(&self, key: &PublicKey) -> bool {
        self.key.key_data() == key.key_data()
    }

    /// Supply before the destination to ssh/scp. Do not merge with options
    /// from another connection, and do not reuse an OpenSSH ControlMaster.
    pub fn strict_args(&self) -> Vec<String> {
        self.strict_args.clone()
    }

    pub fn alias(&self) -> &str {
        &self.alias
    }

    pub fn known_hosts(&self) -> &Path {
        &self.known_hosts
    }
}

fn strict_args(alias: &str, quoted_hosts: String) -> Vec<String> {
        let mut args = vec!["-F".into(), "none".into()];
        for option in [
            "StrictHostKeyChecking=yes".to_string(),
            format!("UserKnownHostsFile={quoted_hosts}"),
            "GlobalKnownHostsFile=none".into(),
            format!("HostKeyAlias={alias}"),
            "HostKeyAlgorithms=ssh-ed25519".into(),
            "CheckHostIP=no".into(),
            "UpdateHostKeys=no".into(),
            "VerifyHostKeyDNS=no".into(),
            "CanonicalizeHostname=no".into(),
            "ControlMaster=no".into(),
            "ControlPath=none".into(),
            "ProxyCommand=none".into(),
            "ProxyJump=none".into(),
            "ForwardAgent=no".into(),
            "IdentityAgent=none".into(),
            "PasswordAuthentication=no".into(),
            "KbdInteractiveAuthentication=no".into(),
        ] {
            args.push("-o".into());
            args.push(option);
        }
        args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake::AuthKind;

    const HOST: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn config() -> WakeConfig {
        WakeConfig {
            workspace_id: "zxl".into(),
            wake_base_url: "https://wake.example.com".into(),
            host_key: HOST.into(),
            wake_auth: AuthKind::SshSig,
        }
    }

    #[test]
    fn pin_is_stable_and_never_replaces_tampered_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = config();
        let pin = SshPin::prepare(dir.path(), &config).unwrap();
        assert!(pin.verify(&PublicKey::from_openssh(HOST).unwrap()));
        assert_eq!(SshPin::prepare(dir.path(), &config).unwrap().known_hosts, pin.known_hosts);
        let mut other = config.clone();
        other.workspace_id = "other".into();
        assert_ne!(SshPin::prepare(dir.path(), &other).unwrap().alias, pin.alias);
        fs::write(&pin.known_hosts, "tampered").unwrap();
        assert!(SshPin::prepare(dir.path(), &config).is_err());
        assert_eq!(fs::read_to_string(&pin.known_hosts).unwrap(), "tampered");
    }

    #[cfg(unix)]
    #[test]
    fn openssh_reads_strict_alias_and_path_with_spaces() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("CC Bridge");
        let pin = SshPin::prepare(&data, &config()).unwrap();
        let out = Command::new("ssh").arg("-G").args(pin.strict_args())
            .arg("localhost").output().expect("OpenSSH required for pin test");
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.lines().any(|line| line == format!("hostkeyalias {}", pin.alias)));
        assert!(stdout.lines().any(|line| line == format!("userknownhostsfile {}", pin.known_hosts.display())));
        assert!(stdout.lines().any(|line| line == "stricthostkeychecking true" || line == "stricthostkeychecking yes"));
        assert!(stdout.lines().any(|line| line == "hostkeyalgorithms ssh-ed25519"));
        assert!(stdout.lines().any(|line| line == "updatehostkeys false" || line == "updatehostkeys no"));
    }
}
