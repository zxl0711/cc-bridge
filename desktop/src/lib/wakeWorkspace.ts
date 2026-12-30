import type { SshConnection, WakeConfig } from "./types";

export function parseWakeWorkspace(raw: string): { host: string; port: number; username: string; wake: WakeConfig } {
  if (raw.length > 8192) throw new Error("配置文件过大");
  const value: unknown = JSON.parse(raw);
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("需要单个工作空间配置");
  const row = value as Record<string, unknown>;
  const { workspace_id, wake_base_url, host_key, wake_auth, host, port, username } = row;
  if (typeof workspace_id !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(workspace_id)
    || typeof wake_base_url !== "string" || typeof host_key !== "string" || !/^ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(host_key)
    || wake_auth !== "sshsig-v1" || typeof host !== "string" || !host.trim() || /[\s/@]/.test(host)
    || typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535
    || typeof username !== "string" || !/^[A-Za-z0-9._][A-Za-z0-9._-]*$/.test(username)) {
    throw new Error("工作空间配置缺少有效的地址、认证方式或主机公钥");
  }
  const url = new URL(wake_base_url);
  if (url.protocol !== "https:" || (wake_base_url !== url.origin && wake_base_url !== url.origin + "/")) throw new Error("Wake 地址必须是 HTTPS origin");
  return { host, port, username, wake: { workspace_id, wake_base_url, host_key, wake_auth } };
}


/** Wake 的导入地址可能早已失效。仅展示当前进程收到的可用地址。 */
export function sshDisplay(conn: SshConnection) {
  const endpoint = conn.wake ? conn.wakeEndpoint : conn;
  const fallback = "连接时获取地址";
  const name = conn.name || conn.wake?.workspace_id || conn.host;
  if (!endpoint) return { name, host: fallback, address: fallback, copy: null };
  const { host, port } = endpoint;
  const formatted = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const address = `${conn.username}@${formatted}:${port}`;
  return { name, host: port === 22 ? host : `${formatted}:${port}`, address, copy: address };
}
