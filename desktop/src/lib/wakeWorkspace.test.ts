import { describe, expect, it } from "vitest";
import { parseWakeWorkspace } from "./wakeWorkspace";

const record = {
  workspace_id: "zxl", host: "192.0.2.20", port: 22, username: "pilot",
  wake_base_url: "https://wake.example.org", wake_auth: "sshsig-v1",
  host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
};
describe("single Wake workspace import", () => {
  it("only supplies public metadata without importing other connections or credential fields", () => {
    const result = parseWakeWorkspace(JSON.stringify({ ...record, keyPath: "/not/trusted", token: "ignored", ssh_connections: [] }));
    expect(result).toEqual({ host: record.host, port: 22, username: "pilot", wake: {
      workspace_id: record.workspace_id, wake_base_url: record.wake_base_url, host_key: record.host_key, wake_auth: "sshsig-v1",
    } });
  });
  it.each([
    { wake_base_url: "http://wake.example.org" },
    { wake_base_url: "https://wake.example.org/path" },
    { workspace_id: "../other" }, { port: 65536 }, { wake_auth: "bearer" },
    { host_key: "ssh-rsa AAA" }, { username: "-oProxyCommand" }, { host: "bad/path" },
  ])("rejects invalid workspace configuration %j", patch => {
    expect(() => parseWakeWorkspace(JSON.stringify({ ...record, ...patch }))).toThrow();
  });
  it("rejects bulk imports", () => expect(() => parseWakeWorkspace(JSON.stringify([record]))).toThrow());
});
