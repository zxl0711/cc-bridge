import { useId, useState } from "react";
import { invoke } from "../../lib/tauri";
import type { SshConnection } from "../../lib/types";
import { parseWakeWorkspace } from "../../lib/wakeWorkspace";
import { Button } from "../ui/button";
import { Field } from "./SshAuthFields";

type Props = {
  form: SshConnection;
  set: <K extends keyof SshConnection>(key: K, value: SshConnection[K]) => void;
};


export function SshWakeFields({ form, set }: Props) {
  const id = useId();
  const [json, setJson] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const apply = () => {
    try {
      const result = parseWakeWorkspace(json);
      set("host", result.host);
      set("port", result.port);
      set("username", result.username);
      set("authType", "key");
      set("proxyJumpId", "");
      set("wake", result.wake);
      if (!form.name.trim()) set("name", result.wake.workspace_id);
      setJson("");
      setError("");
    } catch (e) { setError(String(e)); }
  };
  const generate = async () => {
    setBusy(true);
    setError("");
    try {
      const device = await invoke<{ keyPath: string; publicKey: string }>("ssh_wake_generate_device");
      set("authType", "key");
      set("keyPath", device.keyPath);
      set("rememberPassphrase", false);
      set("encryptedPassphrase", "");
      setPublicKey(device.publicKey);
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  return <details open={form.wake ? true : undefined}>
    <summary>可选：Wake 自动开机</summary>
    <p>使用设备公钥向管理员登记。只导入管理员经可信渠道提供、已核验主机公钥的工作空间配置。</p>
    {!form.id && <Button type="button" variant="outline" disabled={busy || !!publicKey} onClick={() => void generate()}>{busy ? "生成中…" : "生成设备公钥"}</Button>}
    {publicKey && <Field label="发给管理员的设备公钥" htmlFor={id + "-public"}><textarea id={id + "-public"} readOnly value={publicKey} rows={3}/></Field>}
    {form.wake && <p>已启用：{form.wake.workspace_id}（{form.wake.wake_base_url}）</p>}
    <Field label="工作空间 JSON" htmlFor={id + "-config"}><textarea id={id + "-config"} rows={4} value={json} onChange={event => setJson(event.target.value)} placeholder="粘贴管理员提供的单个工作空间配置"/></Field>
    <Button type="button" variant="outline" disabled={!json.trim() || busy} onClick={apply}>导入并固定主机公钥</Button>
    {form.wake && <Button type="button" variant="ghost" onClick={() => set("wake", undefined)}>改为普通 SSH（不再使用 Wake 固定公钥）</Button>}
    {error && <p role="alert" className="ssh-form-error">{error}</p>}
  </details>;
}
