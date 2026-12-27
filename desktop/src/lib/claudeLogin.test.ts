import { describe, expect, it } from "vitest";
import { loginLinkAllowed } from "./claudeLogin";

describe("ephemeral Claude login links", () => {
  it.each(["https://claude.ai/oauth/authorize?a=b", "https://console.anthropic.com/oauth/authorize", "https://platform.claude.com/oauth/authorize"])("accepts the official domain %s", url => {
    expect(loginLinkAllowed("localBrowser", url)).toBe(true);
  });
  it.each(["https://claude.ai.evil.example/oauth", "https://claude.ai@evil.example/oauth", "https://evil.example@claude.ai/oauth", "http://claude.ai/oauth", "file:///tmp/x", "https://claude.ai:444/"])("rejects %s", url => {
    expect(loginLinkAllowed("localBrowser", url)).toBe(false);
  });
  it("opens only the fixed loopback noVNC page in remote mode", () => {
    expect(loginLinkAllowed("remoteBrowser", "http://127.0.0.1:6080/vnc.html")).toBe(true);
    expect(loginLinkAllowed("remoteBrowser", "http://127.0.0.1:6080/vnc.html?foo")).toBe(false);
    expect(loginLinkAllowed("remoteBrowser", "https://claude.ai/")).toBe(false);
  });
});
