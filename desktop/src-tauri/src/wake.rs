//! Provider-independent Wake v1 transport. This module deliberately does not
//! initiate SSH, persist credentials, or change an existing connection.
//! The caller must still verify the SSH handshake against its pinned host key.
use std::{net::IpAddr, time::{Duration, SystemTime, UNIX_EPOCH}};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::{rngs::OsRng, RngCore};
use reqwest::{header::HeaderValue, Method};
use russh::keys::ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use url::Url;

const NAMESPACE: &str = "cc-bridge-wake-v1";
const MAX_RESPONSE: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(180);

/// Public metadata only. The signing key/token is supplied separately from
/// the existing local credential store; never embed it in this configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct WakeConfig {
    pub workspace_id: String,
    pub wake_base_url: String,
    pub host_key: String,
    pub wake_auth: AuthKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthKind {
    #[serde(rename = "sshsig-v1")]
    SshSig,
    #[serde(rename = "bearer")]
    Bearer,
}

/// Borrow secrets only for the request; do not implement Debug or Serialize.
pub enum Credential<'a> {
    SshKey(&'a PrivateKey),
    Bearer(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Only an explicit human connect action can start a stopped workspace.
    Connect,
    /// Probing, restoring a session, and background recovery must remain GET.
    Passive,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub host_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ready,
    Starting,
    Initializing,
    Stopping,
    Stopped,
    Offline,
    Disabled,
    Expired,
    Removed,
    Failed,
    Denied,
    NotFound,
    Unavailable,
}

#[derive(Debug, Deserialize)]
struct Response {
    state: State,
    connection: Option<Endpoint>,
    #[serde(default)]
    retry_after: u64,
    #[serde(default)]
    access_until: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Resolution {
    Ready(Endpoint),
    NotReady(State),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Done,
    Post,
    Poll,
}

fn step(state: State, intent: Intent, sent: bool) -> Step {
    match state {
        State::Stopped | State::Offline if intent == Intent::Connect && !sent => Step::Post,
        State::Starting | State::Initializing | State::Stopping | State::Unavailable => Step::Poll,
        _ => Step::Done,
    }
}

fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn origin(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|_| "Wake URL 无效")?;
    let canonical = parsed.origin().ascii_serialization();
    // Reject userinfo, URL path, query, fragment, implicit normalization and
    // HTTP. A canonical origin is what the server verifies in the signature.
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (raw != canonical && raw != format!("{canonical}/"))
    {
        return Err("Wake URL 必须是 HTTPS origin（不含路径、查询或凭据）".into());
    }
    Ok(canonical)
}

fn host_ok(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

fn pinned_key(raw: &str) -> Result<PublicKey, String> {
    if raw.len() > 1024 || raw.contains(['\r', '\n', '\0']) {
        return Err("Wake SSH 主机公钥无效".into());
    }
    let key = PublicKey::from_openssh(raw).map_err(|_| "Wake SSH 主机公钥无效")?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err("Wake SSH 主机公钥必须使用 Ed25519".into());
    }
    Ok(key)
}

fn message(origin: &str, method: &Method, path: &str, stamp: &str, nonce: &str) -> String {
    format!("{NAMESPACE}\n{origin}\n{}\n{path}\n{stamp}\n{nonce}", method.as_str())
}

fn now() -> Result<u64, String> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs()).map_err(|_| "本机时间无效".into())
}

fn sign(key: &PrivateKey, payload: &str) -> Result<String, String> {
    if key.algorithm() != Algorithm::Ed25519 {
        return Err("Wake 设备密钥必须使用 Ed25519".into());
    }
    let signature = key.sign(NAMESPACE, HashAlg::Sha512, payload.as_bytes())
        .map_err(|_| "Wake 设备签名失败")?;
    let pem = signature.to_pem(LineEnding::LF).map_err(|_| "Wake 签名编码失败")?;
    // The wire protocol carries standard base64 of binary SSHSIG, not PEM.
    let encoded: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    let bytes = STANDARD.decode(&encoded).map_err(|_| "Wake 签名编码失败")?;
    if !bytes.starts_with(b"SSHSIG") {
        return Err("Wake 签名编码失败".into());
    }
    Ok(STANDARD.encode(bytes))
}

fn validate_response(status: u16, response: Response, pin: &PublicKey, stamp: u64)
    -> Result<Response, String>
{
    let expected = match response.state {
        State::Starting | State::Initializing | State::Stopping => 202,
        State::Denied => 403,
        State::NotFound => 404,
        State::Unavailable => 503,
        _ => 200,
    };
    if status != expected || (response.state == State::Ready) != response.connection.is_some() {
        return Err("Wake 响应状态不一致".into());
    }
    if let Some(endpoint) = &response.connection {
        if !host_ok(&endpoint.host) || endpoint.port == 0 {
            return Err("Wake 返回了无效 SSH 地址".into());
        }
        if pinned_key(&endpoint.host_key)?.key_data() != pin.key_data() {
            return Err("Wake SSH 主机公钥变化，请联系管理员核验".into());
        }
        if response.access_until != 0 && response.access_until <= stamp {
            return Err("Wake 工作空间授权已过期".into());
        }
    }
    Ok(response)
}

impl WakeConfig {
    pub(crate) fn validated_pin(&self) -> Result<(String, PublicKey), String> {
        if !valid_id(&self.workspace_id) {
            return Err("Wake 工作空间 ID 无效".into());
        }
        Ok((origin(&self.wake_base_url)?, pinned_key(&self.host_key)?))
    }
}

pub struct WakeClient {
    config: WakeConfig,
    origin: String,
    pin: PublicKey,
    http: reqwest::Client,
}

impl WakeClient {
    pub fn new(config: WakeConfig) -> Result<Self, String> {
        let (origin, pin) = config.validated_pin()?;
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| "无法初始化 Wake HTTPS 客户端")?;
        Ok(Self { config, origin, pin, http })
    }

    async fn request(&self, method: Method, credential: &Credential<'_>) -> Result<Response, String> {
        let action = if method == Method::POST { "wake" } else { "status" };
        let path = format!("/v1/workspaces/{}/{action}", self.config.workspace_id);
        let mut request = self.http.request(method.clone(), format!("{}{path}", self.origin));
        match (self.config.wake_auth, credential) {
            (AuthKind::SshSig, Credential::SshKey(key)) => {
                let stamp = now()?.to_string();
                let mut raw = [0u8; 16];
                OsRng.try_fill_bytes(&mut raw).map_err(|_| "Wake 随机数生成失败")?;
                let nonce = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let payload = message(&self.origin, &method, &path, &stamp, &nonce);
                let mut signature = HeaderValue::from_str(&sign(key, &payload)?)
                    .map_err(|_| "Wake 签名编码失败")?;
                signature.set_sensitive(true);
                request = request.header("X-Wake-Time", stamp)
                    .header("X-Wake-Nonce", nonce).header("X-Wake-Signature", signature);
            }
            (AuthKind::Bearer, Credential::Bearer(token)) => {
                if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err("Wake 鉴权凭据无效".into());
                }
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| "Wake 鉴权凭据无效")?;
                value.set_sensitive(true);
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            _ => return Err("Wake 鉴权方式与本机凭据不一致".into()),
        }
        // Never include response bodies, request URLs, signatures or tokens in errors.
        let mut response = request.send().await.map_err(|_| "Wake HTTPS 请求失败")?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "Wake 响应读取失败")? {
            if chunk.len() > MAX_RESPONSE.saturating_sub(body.len()) {
                return Err("Wake 响应过大".into());
            }
            body.extend_from_slice(&chunk);
        }
        let parsed = serde_json::from_slice(&body).map_err(|_| "Wake 响应格式无效")?;
        validate_response(status, parsed, &self.pin, now()?)
    }

    /// One request only; safe for lightweight probes and background refresh.
    pub async fn status(&self, credential: &Credential<'_>) -> Result<Resolution, String> {
        let response = self.request(Method::GET, credential).await?;
        Ok(match response.connection {
            Some(endpoint) => Resolution::Ready(endpoint),
            None => Resolution::NotReady(response.state),
        })
    }

    /// Bounded connection resolution. First GET, at most one POST on explicit
    /// connect, then GET only. Cancelling the future stops local waiting.
    /// A failed POST is never blindly retried (it might have already succeeded).
    pub async fn resolve(&self, credential: &Credential<'_>, intent: Intent)
        -> Result<Resolution, String>
    {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            let mut response = self.request(Method::GET, credential).await?;
            let mut sent = false;
            let mut unavailable = 0;
            loop {
                if let Some(endpoint) = response.connection {
                    return Ok(Resolution::Ready(endpoint));
                }
                if response.state == State::Unavailable {
                    unavailable += 1;
                    if unavailable >= 3 {
                        return Ok(Resolution::NotReady(State::Unavailable));
                    }
                } else {
                    unavailable = 0;
                }
                match step(response.state, intent, sent) {
                    Step::Done => return Ok(Resolution::NotReady(response.state)),
                    Step::Post => {
                        sent = true;
                        response = self.request(Method::POST, credential).await?;
                    }
                    Step::Poll => {
                        let delay = if response.retry_after == 0 { 5 } else { response.retry_after.clamp(1, 15) };
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        response = self.request(Method::GET, credential).await?;
                    }
                }
            }
        }).await.map_err(|_| "等待 Wake 工作空间就绪超时".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    #[cfg(unix)]
    #[test]
    fn signature_is_verified_by_openssh() {
        use std::{fs, io::Write, process::{Command, Stdio}};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path).status().expect("OpenSSH required for cross-implementation test");
        assert!(status.success());
        let private = russh::keys::load_secret_key(&path, None).unwrap();
        let msg = message("https://example.com", &Method::POST, "/v1/workspaces/zxl/wake", "1798300800", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let encoded = sign(&private, &msg).unwrap();
        let signature = dir.path().join("signature");
        let wrapped = encoded.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
        fs::write(&signature, format!("-----BEGIN SSH SIGNATURE-----\n{wrapped}\n-----END SSH SIGNATURE-----\n")).unwrap();
        let allowed = dir.path().join("allowed_signers");
        fs::write(&allowed, format!("device {}", fs::read_to_string(path.with_extension("pub")).unwrap())).unwrap();
        let verify = |payload: &str| {
            let mut child = Command::new("ssh-keygen")
                .args(["-Y", "verify", "-n", NAMESPACE, "-I", "device", "-f"])
                .arg(&allowed).arg("-s").arg(&signature)
                .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
                .spawn().unwrap();
            child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
            child.wait().unwrap().success()
        };
        assert!(verify(&msg));
        assert!(!verify(&msg.replace("POST", "GET")));
    }

    #[test]
    fn wire_message_and_origin() {
        assert_eq!(message("https://example.com", &Method::POST, "/v1/workspaces/zxl/wake", "1798300800", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "cc-bridge-wake-v1\nhttps://example.com\nPOST\n/v1/workspaces/zxl/wake\n1798300800\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(origin("https://example.com/").unwrap(), "https://example.com");
        for raw in ["http://example.com", "https://example.com/wake", "https://user@example.com", "https://example.com?x=y", "https://example.com/#x", "https://example.com/a/.."] {
            assert!(origin(raw).is_err(), "{raw}");
        }
        for id in ["", "..", "a/b", "a%2fb", "-a", "a b"] {
            assert!(!valid_id(id), "{id}");
        }
        assert!(valid_id("zxl_1"));
    }

    #[test]
    fn passive_never_posts_and_explicit_posts_at_most_once() {
        for state in [State::Ready, State::Starting, State::Initializing, State::Stopping, State::Stopped, State::Offline, State::Disabled, State::Expired, State::Removed, State::Failed, State::Denied, State::NotFound, State::Unavailable] {
            assert_ne!(step(state, Intent::Passive, false), Step::Post);
            assert_ne!(step(state, Intent::Connect, true), Step::Post);
        }
        assert_eq!(step(State::Stopped, Intent::Connect, false), Step::Post);
        assert_eq!(step(State::Offline, Intent::Connect, false), Step::Post);
        assert_eq!(step(State::Unavailable, Intent::Connect, false), Step::Poll);
        assert_eq!(step(State::Denied, Intent::Connect, false), Step::Done);
    }

    #[test]
    fn dynamic_address_never_changes_pin() {
        let pin = pinned_key(HOST_KEY).unwrap();
        for host in ["1.2.3.4", "10.0.0.2", "::1", "mini.local"] {
            let response = Response { state: State::Ready, connection: Some(Endpoint { host: host.into(), port: 22, host_key: HOST_KEY.into() }), retry_after: 0, access_until: 200 };
            assert!(validate_response(200, response, &pin, 100).is_ok());
        }
        let different = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4e";
        for (host, key, port, expiry) in [("1.2.3.4", different, 22, 200), ("-oProxyCommand=x", HOST_KEY, 22, 200), ("1.2.3.4", HOST_KEY, 0, 200), ("1.2.3.4", HOST_KEY, 22, 100)] {
            let response = Response { state: State::Ready, connection: Some(Endpoint { host: host.into(), port, host_key: key.into() }), retry_after: 0, access_until: expiry };
            assert!(validate_response(200, response, &pin, 100).is_err());
        }
        assert!(validate_response(200, Response { state: State::Denied, connection: None, retry_after: 0, access_until: 0 }, &pin, 100).is_err());
    }
}
