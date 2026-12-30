import { useCallback, useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebLinksAddon } from "@xterm/addon-web-links";
import "@xterm/xterm/css/xterm.css";
import { openUrl } from "@tauri-apps/plugin-opener";
import { invoke, listen } from "../../lib/tauri";
import { listenTerminalOutput } from "../../lib/terminalOutput";
import { loginLinkAllowed, type ClaudeLoginMode } from "../../lib/claudeLogin";
import type { SshClosed, SshConnectFailed } from "../../lib/types";
import { Modal } from "../ui/Modal";
import { Button } from "../ui/button";
import { Icon } from "../ui/icon";

// This terminal is ephemeral: no session history, no reconnect, no persisted
// output, and no access to a user's usual SSH terminal scrollback.
function LoginTerminal({ sessionId, mode, onEnded }: {
  sessionId: string; mode: ClaudeLoginMode; onEnded: (message: string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!host.current) return;
    const term = new Terminal({ scrollback: 100, fontSize: 13, convertEol: false });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.loadAddon(new WebLinksAddon((_event, uri) => {
      if (loginLinkAllowed(mode, uri)) void openUrl(uri).catch(() => term.write("\r\n请手动在浏览器打开登录链接。\r\n"));
    }));
    term.open(host.current);
    let cancelled = false;
    const unlisten: Array<() => void> = [];
    const track = async (p: Promise<() => void>) => {
      const off = await p;
      if (cancelled) off();
      else unlisten.push(off);
    };
    const ended = (message: string) => { if (!cancelled) onEnded(message); };
    const input = term.onData(data => {
      void invoke("ssh_input", { sessionId, data }).catch(() => ended("登录连接已断开，请重试。"));
    });
    const resize = () => {
      if (cancelled) return;
      fit.fit();
      void invoke("ssh_resize", { sessionId, rows: term.rows, cols: term.cols }).catch(() => undefined);
    };
    const observer = new ResizeObserver(resize);
    observer.observe(host.current);
    resize();
    term.focus();
    void (async () => {
      try {
        await track(listen<SshClosed>("ssh_closed", event => {
          if (event.sessionId === sessionId) ended("登录会话已结束。请返回对话页重试 Claude Code，确认登录是否成功。");
        }));
        await track(listen<SshConnectFailed>("ssh_connect_failed", event => {
          if (event.sessionId === sessionId) ended(event.reason);
        }));
        await track(listenTerminalOutput(sessionId, (data, parsed) => term.write(data, parsed), () => cancelled));
        if (cancelled) return;
        const closed = await invoke<string[]>("ssh_closed_sessions", { sessionIds: [sessionId] });
        if (closed.includes(sessionId)) ended("登录会话已结束，请检查连接后重试。");
      } catch {
        ended("无法打开登录终端，请重试。");
      }
    })();
    return () => {
      cancelled = true;
      unlisten.forEach(off => off());
      observer.disconnect();
      input.dispose();
      term.clear();
      term.dispose();
    };
  }, [sessionId, mode, onEnded]);
  return <div ref={host} className="h-72 w-full overflow-hidden rounded-md bg-black p-2" aria-label="临时登录终端"/>;
}

export function CcLoginControl({ connectionId, wake, disabled }: {
  connectionId: string; wake: boolean; disabled: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<ClaudeLoginMode>("localBrowser");
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [message, setMessage] = useState("");
  const request = useRef(0);
  const session = useRef<string | null>(null);
  const startingRef = useRef(false);
  const stop = useCallback(() => {
    ++request.current;
    startingRef.current = false;
    const id = session.current;
    session.current = null;
    if (id) void invoke("ssh_disconnect", { sessionId: id }).catch(() => undefined);
  }, []);
  useEffect(() => stop, [stop]);
  const close = () => {
    stop();
    setOpen(false);
    setSessionId(null);
    setStarting(false);
    setMessage("");
  };
  const onEnded = useCallback((reason: string) => {
    stop();
    setSessionId(null);
    setStarting(false);
    setMessage(reason);
  }, [stop]);
  const start = async () => {
    if (startingRef.current || session.current) return;
    startingRef.current = true;
    const id = ++request.current;
    setStarting(true);
    setMessage("");
    try {
      const sid = await invoke<string>("ssh_connect", {
        args: { connectionId, wake, loginMode: mode, rows: 24, cols: 100 },
      });
      if (request.current !== id) {
        await invoke("ssh_disconnect", { sessionId: sid }).catch(() => undefined);
        return;
      }
      session.current = sid;
      setSessionId(sid);
    } catch (error) {
      if (request.current === id) setMessage(String(error));
    } finally {
      if (request.current === id) {
        startingRef.current = false;
        setStarting(false);
      }
    }
  };
  return <>
    <button type="button" className="cc-chat-icon" disabled={disabled} title="登录远程 Claude Code" aria-label="登录远程 Claude Code" onClick={() => setOpen(true)}><Icon name="lock" size={17}/></button>
    <Modal open={open} onClose={close} closeOnOverlay={false} ariaLabel="登录远程 Claude Code" className="modal-surface w-full max-w-2xl p-5">
      <h2 className="text-base font-semibold">登录远程 Claude Code</h2>
      <p className="my-2 text-sm">使用自己的 Claude 账号，在受支持地区完成官方登录。关闭此窗口会结束临时 SSH 登录会话。</p>
      {!sessionId && <div className="my-4 flex flex-col gap-2">
        <label><input type="radio" checked={mode === "localBrowser"} disabled={starting} onChange={() => setMode("localBrowser")}/> 本地浏览器（推荐）</label>
        <label><input type="radio" checked={mode === "remoteBrowser"} disabled={starting} onChange={() => setMode("remoteBrowser")}/> 远程临时浏览器（服务器需预先安装 helper）</label>
      </div>}
      {sessionId && <><p className="my-2 text-sm">{mode === "localBrowser" ? "核对 SSH 主机指纹（首次连接时），点击官方登录链接，按提示将授权码粘贴回终端。" : "点击终端中的 noVNC 地址，输入临时密码；将官方登录链接复制到远程浏览器。按提示完成登录。"}</p><LoginTerminal sessionId={sessionId} mode={mode} onEnded={onEnded}/></>}
      {message && <p role="status" className="my-2 text-sm">{message}</p>}
      <div className="mt-4 flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={close}>{starting || sessionId ? "取消登录" : "关闭"}</Button>
        {!sessionId && <Button type="button" disabled={starting} onClick={() => void start()}>{starting ? "连接中…" : "开始登录"}</Button>}
      </div>
    </Modal>
  </>;
}
