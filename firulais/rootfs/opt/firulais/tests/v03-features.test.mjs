import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createAuthenticator } from "../src/auth.mjs";
import {
  CHROMIUM_HAOS_ARGS,
  createBrowserManager,
  disableWebAuthnInCloudBrowser,
  pruneProfileCaches,
} from "../src/browser-manager.mjs";
import { loadConfig } from "../src/config.mjs";
import { computeSnapshotDiff } from "../src/diff.mjs";
import { scrubMarkdown } from "../src/read.mjs";
import { createApp } from "../src/server.mjs";

describe("Firulais v0.3.0 features (diff, read, hit-test, batch, auto-dialog)", () => {
  it("computes semantic snapshot diffs across ref renumbering and detects disabled/enabled state transitions", () => {
    const first = {
      url: "https://app.example.com/login",
      title: "Login",
      refs: {
        e1: { ref: "e1", role: "textbox", name: "Email", tagName: "input", isDisabled: false, frameIndex: 0 },
        e2: { ref: "e2", role: "button", name: "Continuar", tagName: "button", isDisabled: true, frameIndex: 0 },
      },
    };

    const initialDiff = computeSnapshotDiff(null, first);
    expect(initialDiff.isInitial).toBe(true);
    expect(initialDiff.summary.added).toBe(2);

    // Same elements renumbered because a new banner link appeared at top, plus Continuar became enabled
    const second = {
      url: "https://app.example.com/login",
      title: "Login",
      refs: {
        e1: { ref: "e1", role: "link", name: "Ayuda", tagName: "a", isDisabled: false, frameIndex: 0 },
        e2: { ref: "e2", role: "textbox", name: "Email", tagName: "input", isDisabled: false, frameIndex: 0 },
        e3: { ref: "e3", role: "button", name: "Continuar", tagName: "button", isDisabled: false, frameIndex: 0 },
      },
    };

    const delta = computeSnapshotDiff(first, second);
    expect(delta.hasChanges).toBe(true);
    expect(delta.summary).toEqual({ added: 1, removed: 0, changed: 1 });
    expect(delta.diffText).toContain('+ link "Ayuda" [e1]');
    expect(delta.diffText).toContain('~ button "Continuar" [e3] [now enabled]');

    const noChange = computeSnapshotDiff(second, second);
    expect(noChange.hasChanges).toBe(false);
    expect(noChange.diffText).toBe("(no visible DOM changes)");
  });

  it("scrubs secrets in Reader-Mode Markdown while preserving structure", () => {
    const raw = "# Report\n\nAuth: Bearer abcdef1234567890xyz\n\n\nToken: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234567\n";
    const clean = scrubMarkdown(raw);
    expect(clean).toContain("# Report\n\n");
    expect(clean).toContain("Bearer [REDACTED:TOKEN]");
    expect(clean).toContain("[REDACTED:JWT]");
    expect(clean).not.toContain("abcdef1234567890xyz");
  });

  it("fails fast on disabled or occluded clicks, auto-dismisses JS dialogs, supports /read and /batch", async () => {
    const pageEvents = new EventEmitter();
    const clicks = [];
    const fills = [];
    let preflightResponse = { status: "ok" };
    let snapCallCount = 0;

    const fakePage = {
      url: () => "https://portal.example.com/dashboard",
      title: async () => "Portal",
      on: (ev, fn) => pageEvents.on(ev, fn),
      isClosed: () => false,
      goto: vi.fn(async () => {}),
      evaluate: vi.fn(async (fn, arg) => {
        // Detect preflightClickCheck by string ref arg ("e1", "e2")
        if (typeof arg === "string" && /^e\d+$/.test(arg)) {
          return preflightResponse;
        }
        // Detect settlePage by numeric budget arg
        if (typeof arg === "number") {
          return true;
        }
        // Detect extractPageMarkdown (no arg)
        if (arg === undefined) {
          return "# Dashboard\n\nWelcome to Firulais v0.3!\n\nBearer secretToken1234567890";
        }
        // Otherwise captureAccessibleSnapshot
        snapCallCount += 1;
        return {
          nodes: [
            {
              ref: "e1",
              role: "textbox",
              name: "Buscar",
              tagName: "input",
              isPassword: false,
              isDisabled: false,
              value: "",
              bbox: { x: 10, y: 10, width: 200, height: 36 },
            },
            {
              ref: "e2",
              role: "button",
              name: "Enviar",
              tagName: "button",
              isPassword: false,
              isDisabled: snapCallCount === 1,
              value: "",
              bbox: { x: 10, y: 60, width: 120, height: 40 },
            },
          ],
          nextCounter: 3,
        };
      }),
      locator: (sel) => ({
        first: () => ({
          click: async () => {
            clicks.push(sel);
          },
          fill: async (val) => {
            fills.push({ sel, val });
          },
          selectOption: async () => {},
        }),
      }),
      keyboard: { insertText: vi.fn(async () => {}), press: vi.fn(async () => {}) },
      mouse: { wheel: vi.fn(async () => {}) },
      screenshot: vi.fn(async () => Buffer.from("jpg")),
    };

    const deps = {
      spawnFn: () => {
        const proc = new EventEmitter();
        proc.killed = false;
        proc.kill = () => {
          proc.killed = true;
        };
        return proc;
      },
      readCgroupRamMb: async () => 350,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      chromium: {
        launchPersistentContext: async () => ({
          addInitScript: vi.fn(async () => {}),
          route: vi.fn(async () => {}),
          pages: () => [fakePage],
          newPage: async () => fakePage,
          storageState: vi.fn(async () => {}),
          close: vi.fn(async () => {}),
        }),
      },
    };

    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });
    const manager = createBrowserManager(config, deps);
    const authenticator = createAuthenticator(config);
    const { server } = createApp({ config, manager, authenticator });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

    try {
      const base = `http://127.0.0.1:${server.address().port}`;
      const headers = {
        authorization: "Bearer test-firulais-bearer-secret-9999",
        "content-type": "application/json",
      };

      const created = await (await fetch(`${base}/v1/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({ mode: "ephemeral" }),
      })).json();
      const sid = created.value.sessionId;

      // Simulate a blocking JS alert() dialog -> auto-dismissed & recorded
      const dismissSpy = vi.fn(async () => {});
      pageEvents.emit("dialog", {
        type: () => "alert",
        message: () => "Session expiring soon",
        dismiss: dismissSpy,
        accept: vi.fn(async () => {}),
      });
      await new Promise((r) => setTimeout(r, 15));
      expect(dismissSpy).toHaveBeenCalledTimes(1);

      // Initial snapshot includes recentDialogs and initial diff
      const snap1 = await (await fetch(`${base}/v1/sessions/${sid}/snapshot`, { headers })).json();
      expect(snap1.value.recentDialogs).toHaveLength(1);
      expect(snap1.value.recentDialogs[0].message).toBe("Session expiring soon");
      expect(snap1.value.diff.isInitial).toBe(true);

      // Pre-click hit-test catches occluded element in <20ms without touching Playwright click
      preflightResponse = { status: "occluded", blocker: '<div role="dialog"> "Aceptar cookies"' };
      const occludedRes = await fetch(`${base}/v1/sessions/${sid}/act`, {
        method: "POST",
        headers,
        body: JSON.stringify({ kind: "click", ref: "e2" }),
      });
      expect(occludedRes.status).toBe(409);
      const occludedBody = await occludedRes.json();
      expect(occludedBody.error.code).toBe("ELEMENT_OCCLUDED");
      expect(occludedBody.error.message).toContain("Aceptar cookies");
      expect(clicks).toHaveLength(0);

      // Pre-click hit-test catches disabled button immediately
      preflightResponse = { status: "disabled", label: "Enviar" };
      const disabledRes = await fetch(`${base}/v1/sessions/${sid}/act`, {
        method: "POST",
        headers,
        body: JSON.stringify({ kind: "click", ref: "e2" }),
      });
      expect(disabledRes.status).toBe(409);
      expect((await disabledRes.json()).error.code).toBe("ELEMENT_DISABLED");

      // Atomic /batch executes fill + wait + click in 1 round-trip and returns post-batch snapshot + diff
      preflightResponse = { status: "ok" };
      const batchRes = await (await fetch(`${base}/v1/sessions/${sid}/batch`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          actions: [
            { kind: "fill", ref: "e1", value: "factura" },
            { kind: "wait", ms: 50 },
            { kind: "click", ref: "e2" },
          ],
        }),
      })).json();
      expect(batchRes.ok).toBe(true);
      expect(batchRes.value.completedCount).toBe(3);
      expect(batchRes.value.stoppedEarly).toBe(false);
      expect(fills).toEqual([{ sel: '[data-firulais-ref="e1"]', val: "factura" }]);
      expect(clicks).toEqual(['[data-firulais-ref="e2"]']);
      expect(batchRes.value.snapshot.diff.diffText).toContain('[now enabled]');

      // Reader Mode /read returns scrubbed Markdown
      const readRes = await (await fetch(`${base}/v1/sessions/${sid}/read?maxChars=5000`, { headers })).json();
      expect(readRes.ok).toBe(true);
      expect(readRes.value.markdown).toContain("# Dashboard");
      expect(readRes.value.markdown).toContain("Bearer [REDACTED:TOKEN]");
    } finally {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("includes anti-automation hygiene and prunes Chromium cache bloat without touching cookies", async () => {
    expect(CHROMIUM_HAOS_ARGS).toContain("--disable-blink-features=AutomationControlled");
    expect(CHROMIUM_HAOS_ARGS.some((a) => a.includes("HttpsUpgrades"))).toBe(true);

    // Verify navigator.webdriver neutralization
    const prevNav = globalThis.navigator;
    const fakeProto = { webdriver: true };
    const fakeNav = Object.create(fakeProto);
    Object.defineProperty(globalThis, "navigator", { value: fakeNav, configurable: true, writable: true });
    try {
      disableWebAuthnInCloudBrowser();
      expect(fakeNav.webdriver).toBeUndefined();
    } finally {
      Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true, writable: true });
    }

    // Verify pruneProfileCaches removes Cache/GPUCache/Code Cache while keeping Cookies & storage-state.json
    const tmpProfile = await fs.mkdtemp(path.join(os.tmpdir(), "firulais-prune-test-"));
    try {
      await fs.mkdir(path.join(tmpProfile, "Default", "Cache"), { recursive: true });
      await fs.mkdir(path.join(tmpProfile, "Default", "GPUCache"), { recursive: true });
      await fs.mkdir(path.join(tmpProfile, "Default", "Service Worker", "CacheStorage"), { recursive: true });
      await fs.writeFile(path.join(tmpProfile, "Default", "Cache", "blob1"), "x");
      await fs.writeFile(path.join(tmpProfile, "Default", "Cookies"), "sqlite-cookies");
      await fs.writeFile(path.join(tmpProfile, "storage-state.json"), '{"cookies":[]}');

      await pruneProfileCaches(tmpProfile);

      await expect(fs.access(path.join(tmpProfile, "Default", "Cache"))).rejects.toThrow();
      await expect(fs.access(path.join(tmpProfile, "Default", "GPUCache"))).rejects.toThrow();
      await expect(fs.access(path.join(tmpProfile, "Default", "Service Worker", "CacheStorage"))).rejects.toThrow();
      expect(await fs.readFile(path.join(tmpProfile, "Default", "Cookies"), "utf8")).toBe("sqlite-cookies");
      expect(await fs.readFile(path.join(tmpProfile, "storage-state.json"), "utf8")).toBe('{"cookies":[]}');
    } finally {
      await fs.rm(tmpProfile, { recursive: true, force: true });
    }
  });
});
