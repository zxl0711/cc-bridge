import { useId, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "../../lib/tauri";
import { Button } from "../ui/button";

interface Device {
  keyPath: string;
  publicKey: string;
}

interface Props {
  keyPath: string;
  passphrase: string;
  onGenerated: (path: string) => void;
}

/** A local device identity is useful for any SSH server, including plain SSH. */
export default function SshDeviceKey({ keyPath, passphrase, onGenerated }: Props) {
  const id = useId();
  const [device, setDevice] = useState<Device | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  const revision = useRef(0);
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  useLayoutEffect(() => {
    // A changed path/phrase or a switched-away auth panel invalidates a late reply.
    revision.current++;
    return () => { revision.current++; };
  }, [keyPath, passphrase]);

  const generate = async () => {
    if (keyPath.trim() || passphrase || pending.current) return;
    const token = revision.current;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await invoke<Device>("ssh_wake_generate_device");
      if (revision.current !== token) return;
      onGenerated(result.keyPath);
      setDevice(result);
    } catch (e) {
      if (revision.current === token) setError(String(e));
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  };

  return <div>
    <Button type="button" variant="outline" disabled={busy || !!keyPath.trim() || !!passphrase}
      onClick={() => void generate()}>{busy ? "生成中…" : "生成设备公钥"}</Button>
    <p className="ssh-field-help">私钥只保存在本机。将公钥交给服务器管理员授权；无需启用 Wake。</p>
    {device && device.keyPath === keyPath && <div>
      <label htmlFor={id}>发给管理员的设备公钥</label>
      <textarea id={id} readOnly value={device.publicKey} rows={3}/>
      <p className="ssh-field-help">之后也可在私钥同目录找到 id_ed25519.pub。</p>
    </div>}
    {error && <p role="alert" className="ssh-form-error">{error}</p>}
  </div>;
}
