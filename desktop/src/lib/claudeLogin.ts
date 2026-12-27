// Only open official HTTPS login URLs or the per-session loopback noVNC page.
// Never open arbitrary URLs supplied by an SSH peer.
export type ClaudeLoginMode = "localBrowser" | "remoteBrowser";

export function loginLinkAllowed(mode: ClaudeLoginMode, raw: string): boolean {
  try {
    const url = new URL(raw);
    if (url.username || url.password) return false;
    if (mode === "remoteBrowser") {
      return url.href === "http://127.0.0.1:6080/vnc.html";
    }
    return url.protocol === "https:" && !url.port &&
      ["claude.ai", "claude.com", "console.anthropic.com", "platform.claude.com"].includes(url.hostname);
  } catch {
    return false;
  }
}
