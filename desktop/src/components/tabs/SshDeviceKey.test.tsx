// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "../../lib/tauri";
import SshDeviceKey from "./SshDeviceKey";

vi.mock("../../lib/tauri", () => ({ invoke: vi.fn() }));
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const device = { keyPath: "/local/device/id_ed25519", publicKey: "ssh-ed25519 test-public" };
const onGenerated = vi.fn();
let root: Root, host: HTMLDivElement;
const render = (keyPath = "", passphrase = "") => act(async () => root.render(
  <SshDeviceKey keyPath={keyPath} passphrase={passphrase} onGenerated={onGenerated}/>,
));
const button = () => host.querySelector<HTMLButtonElement>("button")!;

beforeEach(() => {
  vi.resetAllMocks();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => { await act(async () => root.unmount()); host.remove(); });

it("generates a device without Wake and shows only the matching public key", async () => {
  vi.mocked(invoke).mockResolvedValue(device);
  await render();
  expect(invoke).not.toHaveBeenCalled();
  await act(async () => button().click());
  expect(invoke).toHaveBeenCalledExactlyOnceWith("ssh_wake_generate_device");
  expect(onGenerated).toHaveBeenCalledExactlyOnceWith(device.keyPath);
  await render(device.keyPath);
  const key = host.querySelector<HTMLTextAreaElement>("textarea")!;
  expect(key.readOnly).toBe(true);
  expect(key.value).toBe(device.publicKey);
  expect(button().disabled).toBe(true);
  await render("/another/id_ed25519");
  expect(host.querySelector("textarea")).toBeNull();
});

it("never replaces a supplied key or a typed passphrase", async () => {
  await render("/existing/id_ed25519");
  expect(button().disabled).toBe(true);
  await act(async () => button().click());
  await render("", "existing-passphrase");
  expect(button().disabled).toBe(true);
  await act(async () => button().click());
  expect(invoke).not.toHaveBeenCalled();
});

it("ignores late generation results after the user chooses another key", async () => {
  let finish!: (value: typeof device) => void;
  vi.mocked(invoke).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  await render();
  await act(async () => button().click());
  expect(button().disabled).toBe(true);
  await render("/existing/id_ed25519");
  await act(async () => { finish(device); });
  expect(onGenerated).not.toHaveBeenCalled();
  expect(host.querySelector("textarea")).toBeNull();
});

it("ignores late generation results after closing the auth panel", async () => {
  let finish!: (value: typeof device) => void;
  vi.mocked(invoke).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  await render();
  await act(async () => button().click());
  await act(async () => root.render(null));
  await act(async () => { finish(device); });
  expect(onGenerated).not.toHaveBeenCalled();
});
