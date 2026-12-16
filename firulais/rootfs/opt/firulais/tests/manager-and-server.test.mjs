import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import WebSocket, { WebSocketServer } from "ws";
import { createAuthenticator } from "../src/auth.mjs";
import { createBrowserManager, disableWebAuthnInCloudBrowser } from "../src/browser-manager.mjs";
import { loadConfig } from "../src/config.mjs";
import { createApp } from "../src/server.mjs";

function createFakePage() {
  let currentUrl = "https://example.com";
  const clicks = [];
  const insertedTexts = [];
  const fills = [];

  const page = {
    url: () => currentUrl,
    title: async () => "Example Portal",
    goto: async (url) => {
      currentUrl = url;
    },
    evaluate: async (fn, arg) => {
      // Simulate snapshot extraction (numeric maxNodes arg or { limit } object) vs screenshot overlay
      if (typeof arg === "number" || (arg && typeof arg.limit === "number")) {
        return [
          {
            ref: "e1",
            role: "button",
            name: "Confirm Payment",
            tagName: "button",
            isPassword: false,
            value: "",
            bbox: { x: 10, y: 20, width: 120, height: 36 },
          },
          {
            ref: "e2",
            role: "textbox",
            name: "Password",
            tagName: "input",
            inputType: "password",
            isPassword: true,
            value: "[REDACTED]",
            bbox: { x: 10, y: 70, width: 200, height: 32 },
          },
        ];
      }
      return undefined;
    },
    screenshot: async () => Buffer.from("fake-jpeg-bytes"),
    locator: (sel) => ({
      first: () => ({
        click: async (opts) => clicks.push({ sel, opts }),
        fill: async (val) => fills.push({ sel, val }),
        selectOption: async () => {},
      }),
    }),
    keyboard: {
      insertText: async (text) => insertedTexts.push(text),
      press: async () => {},
    },
    mouse: {
      click: async (x, y) => clicks.push({ x, y }),
      dblclick: async (x, y) => clicks.push({ dbl: true, x, y }),
      move: async () => {},
      wheel: async () => {},
    },
    setViewportSize: async () => {},
    close: async () => {},
    _clicks: clicks,
    _insertedTexts: insertedTexts,
    _fills: fills,
  };

  return page;
}

function createFakeDeps({ ramMb = 400, nowRef = { value: 1_000_000 } } = {}) {
  let lastPage = null;
  let spawnedProcs = [];

  const spawnFn = vi.fn(() => {
    const proc = new EventEmitter();
    proc.killed = false;
    proc.kill = vi.fn(() => {
      proc.killed = true;
      proc.emit("exit", 0);
    });
    spawnedProcs.push(proc);
    return proc;
  });

  const chromium = {
    launchPersistentContext: vi.fn(async () => {
      lastPage = createFakePage();
      const ctx = {
        _routeHandler: null,
        route: vi.fn(async (_pattern, handler) => {
          ctx._routeHandler = handler;
        }),
        pages: () => [lastPage],
        newPage: async () => lastPage,
        on: vi.fn(),
        storageState: vi.fn(async () => {}),
        close: vi.fn(async () => {}),
      };
      chromium._lastContext = ctx;
      return ctx;
    }),
    _lastContext: null,
  };

  const lookupFn = vi.fn(async (host) => {
    if (host === "evil.example.com") return [{ address: "192.168.1.10", family: 4 }];
    return [{ address: "93.184.216.34", family: 4 }];
  });

  return {
    chromium,
    spawnFn,
    readCgroupRamMb: async () => ramMb,
    lookupFn,
    nowFn: () => nowRef.value,
    getLastPage: () => lastPage,
    getSpawnedProcs: () => spawnedProcs,
  };
}

describe("BrowserManager & HTTP/WS Server Integration", () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it("enforces auth, session limits, memory pressure, HITL pause, anti-drift digest, and auto-sleep", async () => {
    const tmpProfiles = await fs.mkdtemp(path.join(os.tmpdir(), "firulais-profiles-"));
    cleanups.push(() => fs.rm(tmpProfiles, { recursive: true, force: true }));

    const nowRef = { value: 1_000_000 };
    const deps = createFakeDeps({ ramMb: 420, nowRef });
    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
      PROFILES_DIR: tmpProfiles,
      MAX_RAM_MB: "1250",
      IDLE_SLEEP_SEC: "180",
    });

    const manager = createBrowserManager(config, deps);
    const authenticator = createAuthenticator(config);
    const { server } = createApp({ config, manager, authenticator });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(async () => {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
    });

    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const authHeaders = {
      authorization: "Bearer test-firulais-bearer-secret-9999",
      "content-type": "application/json",
    };

    // 1. Public liveness probe vs authenticated /v1/health
    expect((await fetch(`${base}/health`)).status).toBe(200);
    expect((await fetch(`${base}/v1/health`)).status).toBe(401);
    const healthRes = await fetch(`${base}/v1/health`, { headers: authHeaders });
    expect(healthRes.status).toBe(200);

    // 2. Create persistent session & reject concurrent 2nd session (409)
    const createRes = await fetch(`${base}/v1/sessions`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ mode: "persistent", profileSlug: "inco-work" }),
    });
    expect(createRes.status).toBe(201);
    const { value: session } = await createRes.json();
    expect(session.profileSlug).toBe("inco-work");

    const conflictRes = await fetch(`${base}/v1/sessions`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ mode: "ephemeral" }),
    });
    expect(conflictRes.status).toBe(409);

    // 3. Snapshot redacts password & produces domDigest
    const snapRes = await fetch(`${base}/v1/sessions/${session.sessionId}/snapshot`, {
      headers: authHeaders,
    });
    expect(snapRes.status).toBe(200);
    const { value: snap } = await snapRes.json();
    expect(snap.treeText).toContain('button "Confirm Payment" [e1]');
    expect(snap.refs.e2.isPassword).toBe(true);
    expect(snap.refs.e1.domDigest).toBeTruthy();

    // 4. Anti-drift domDigest check aborts click without touching DOM
    const staleRes = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "click", ref: "e1", expectedDomDigest: "deadbeef0000" }),
    });
    expect(staleRes.status).toBe(409);
    expect((await staleRes.json()).error.code).toBe("STALE_DOM_DIGEST");
    expect(deps.getLastPage()._clicks).toHaveLength(0);

    // 5. Pause blocks agent click (409) but allows human 2FA insertText
    expect(
      (await fetch(`${base}/v1/sessions/${session.sessionId}/pause`, { method: "POST", headers: authHeaders })).status
    ).toBe(200);

    const blockedAct = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "click", ref: "e1" }),
    });
    expect(blockedAct.status).toBe(409);
    expect((await blockedAct.json()).error.code).toBe("SESSION_PAUSED_HITL");

    const otpRes = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "insertText", text: "482910" }),
    });
    expect(otpRes.status).toBe(200);
    expect(deps.getLastPage()._insertedTexts).toEqual(["482910"]);

    // Human operator UI click with bypassHitlPause: true is allowed while agent stays blocked
    const humanOverrideFill = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "fill", ref: "e2", value: "my-pass", bypassHitlPause: true }),
    });
    expect(humanOverrideFill.status).toBe(200);

    // 6. Auto-sleep does NOT kill paused_hitl session
    nowRef.value += 250_000;
    const pausedTick = await manager.tickIdle();
    expect(pausedTick.slept).toBe(false);
    expect(pausedTick.reason).toBe("paused_hitl");

    // 7. Resume unlocks action and allows idle sleep after inactivity
    expect(
      (await fetch(`${base}/v1/sessions/${session.sessionId}/resume`, { method: "POST", headers: authHeaders })).status
    ).toBe(200);

    const okClick = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "click", ref: "e1", expectedDomDigest: snap.refs.e1.domDigest }),
    });
    expect(okClick.status).toBe(200);
    expect(deps.getLastPage()._clicks).toHaveLength(1);

    // 8. SSRF navigation blocked with 403
    const ssrfRes = await fetch(`${base}/v1/sessions/${session.sessionId}/act`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ kind: "navigate", url: "https://evil.example.com" }),
    });
    expect(ssrfRes.status).toBe(403);
    expect((await ssrfRes.json()).error.code).toBe("SSRF_BLOCKED");

    // 9. Idle sleep tears down Chromium & Xvnc
    nowRef.value += 200_000;
    const sleptTick = await manager.tickIdle();
    expect(sleptTick.slept).toBe(true);
    const postSleepHealth = await manager.getHealth();
    expect(postSleepHealth.xvncRunning).toBe(false);
    expect(postSleepHealth.activeSessions).toBe(0);
  });

  it("rejects new sessions with 503 MEMORY_PRESSURE when cgroup RAM exceeds limit", async () => {
    const deps = createFakeDeps({ ramMb: 1400 });
    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
      MAX_RAM_MB: "1250",
    });
    const manager = createBrowserManager(config, deps);
    const res = await manager.createSession({ mode: "ephemeral" });
    expect(res.ok).toBe(false);
    expect(res.status).toBe(503);
    expect(res.code).toBe("MEMORY_PRESSURE");
  });

  it("enforces server-side viewOnly RFB input filtering on /ws/live", async () => {
    // Fake upstream KasmVNC WebSocket server
    const receivedAtXvnc = [];
    const fakeXvncWss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await new Promise((resolve) => fakeXvncWss.once("listening", resolve));
    fakeXvncWss.on("connection", (ws) => {
      ws.on("message", (data) => receivedAtXvnc.push(Buffer.from(data)));
    });
    cleanups.push(() => new Promise((resolve) => fakeXvncWss.close(resolve)));

    const xvncPort = fakeXvncWss.address().port;
    const deps = createFakeDeps({ ramMb: 300 });
    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
      XVNC_HOST: "127.0.0.1",
      XVNC_PORT: String(xvncPort),
    });

    const manager = createBrowserManager(config, deps);
    const sessionRes = await manager.createSession({ mode: "ephemeral" });
    expect(sessionRes.ok).toBe(true);

    const { server } = createApp({ config, manager });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(async () => {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
    });

    const appPort = server.address().port;
    const clientWs = new WebSocket(
      `ws://127.0.0.1:${appPort}/ws/live?sid=${sessionRes.value.sessionId}&viewOnly=1&token=test-firulais-bearer-secret-9999`
    );
    await new Promise((resolve) => clientWs.once("open", resolve));

    // Send KeyEvent (4), PointerEvent (5), and FramebufferUpdateRequest (3)
    clientWs.send(Buffer.from([4, 1, 0, 0, 0, 0, 0, 65]));
    clientWs.send(Buffer.from([5, 1, 0, 10, 0, 20]));
    clientWs.send(Buffer.from([3, 0, 0, 0, 0, 0, 5, 0, 3, 32]));

    await new Promise((resolve) => setTimeout(resolve, 100));
    clientWs.close();

    // Only FramebufferUpdateRequest (3) should reach Xvnc; KeyEvent (4) & PointerEvent (5) dropped
    expect(receivedAtXvnc).toHaveLength(1);
    expect(receivedAtXvnc[0][0]).toBe(3);
  });

  it("captures loopback OAuth callbacks without opening localhost sockets and consumes single-use", async () => {
    const deps = createFakeDeps({ ramMb: 300 });
    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });

    const manager = createBrowserManager(config, deps);
    const { server } = createApp({ config, manager });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(async () => {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
    });

    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const headers = {
      authorization: "Bearer test-firulais-bearer-secret-9999",
      "content-type": "application/json",
    };

    const { value: session } = await (
      await fetch(`${base}/v1/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({ mode: "ephemeral" }),
      })
    ).json();

    // Non-loopback prefix rejected with 400
    const badArm = await fetch(`${base}/v1/sessions/${session.sessionId}/oauth-capture`, {
      method: "POST",
      headers,
      body: JSON.stringify({ prefix: "https://attacker.example.com/cb" }),
    });
    expect(badArm.status).toBe(400);

    // Valid loopback prefix armed
    const goodArm = await fetch(`${base}/v1/sessions/${session.sessionId}/oauth-capture`, {
      method: "POST",
      headers,
      body: JSON.stringify({ prefix: "http://127.0.0.1:54321/callback", ttlSec: 120 }),
    });
    expect(goodArm.status).toBe(200);

    // Simulate IdP redirecting Chromium to loopback callback
    const fulfill = vi.fn(async () => {});
    const cont = vi.fn(async () => {});
    const abort = vi.fn(async () => {});
    const callbackUrl = "http://127.0.0.1:54321/callback?code=oauth_code_123&state=xyz";

    await deps.chromium._lastContext._routeHandler({
      request: () => ({ url: () => callbackUrl }),
      fulfill,
      continue: cont,
      abort,
    });

    // Fulfilled locally without ever continuing to socket
    expect(fulfill).toHaveBeenCalledTimes(1);
    expect(cont).not.toHaveBeenCalled();

    // First consume returns captured callbackUrl
    const firstConsume = await (
      await fetch(`${base}/v1/sessions/${session.sessionId}/oauth-capture/consume`, {
        method: "POST",
        headers,
      })
    ).json();
    expect(firstConsume.value).toEqual({ captured: true, callbackUrl });

    // Second consume returns empty (single-use wiped from memory)
    const secondConsume = await (
      await fetch(`${base}/v1/sessions/${session.sessionId}/oauth-capture/consume`, {
        method: "POST",
        headers,
      })
    ).json();
    expect(secondConsume.value).toEqual({ captured: false, callbackUrl: null });
  });

  it("supports dynamic mobile/desktop viewport resize and CDP live canvas WebSocket with viewOnly enforcement", async () => {
    const deps = createFakeDeps({ ramMb: 300 });
    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });

    const manager = createBrowserManager(config, deps);
    const { server } = createApp({ config, manager });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(async () => {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
    });

    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const headers = {
      authorization: "Bearer test-firulais-bearer-secret-9999",
      "content-type": "application/json",
    };

    const { value: session } = await (
      await fetch(`${base}/v1/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({ mode: "ephemeral" }),
      })
    ).json();

    // Resize to mobile 390x844 via REST
    const vpRes = await (
      await fetch(`${base}/v1/sessions/${session.sessionId}/viewport`, {
        method: "POST",
        headers,
        body: JSON.stringify({ width: 390, height: 844, preset: "mobile" }),
      })
    ).json();
    expect(vpRes.ok).toBe(true);
    expect(vpRes.value.viewport).toEqual({ width: 390, height: 844 });

    // Connect CDP live WS while session is active -> input is locked (AGENT_RUNNING)
    const ws = new WebSocket(
      `ws://127.0.0.1:${port}/ws/live?sid=${session.sessionId}&mode=cdp&viewOnly=0&token=test-firulais-bearer-secret-9999`
    );
    const messages = [];
    ws.on("message", (d) => messages.push(JSON.parse(d.toString("utf8"))));
    await new Promise((resolve) => ws.once("open", resolve));
    await new Promise((resolve) => setTimeout(resolve, 60));

    ws.send(JSON.stringify({ type: "click", x: 100, y: 200 }));
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(messages.some((m) => m.type === "locked")).toBe(true);
    expect(deps.getLastPage()._clicks).toHaveLength(0);

    // Pause for human takeover -> click now reaches page.mouse.click!
    await manager.pause(session.sessionId);
    ws.send(JSON.stringify({ type: "click", x: 120, y: 240 }));
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(deps.getLastPage()._clicks).toEqual([{ x: 120, y: 240 }]);

    ws.close();
  });

  it("extracts and clicks elements inside cross-origin child iframes with offset-adjusted bboxes", async () => {
    const iframeClicks = [];
    const childFrame = {
      url: () => "https://checkout.stripe.com/embed",
      frameElement: async () => ({ boundingBox: async () => ({ x: 100, y: 200, width: 400, height: 300 }) }),
      evaluate: async (_fn, { start, offsetX, offsetY }) => ({
        nodes: [
          {
            ref: `e${start}`,
            role: "button",
            name: "Pay Inside Iframe",
            tagName: "button",
            isPassword: false,
            value: "",
            bbox: { x: 20 + offsetX, y: 30 + offsetY, width: 140, height: 40 },
          },
        ],
        nextCounter: start + 1,
      }),
      locator: (sel) => ({
        first: () => ({
          click: async () => iframeClicks.push(sel),
        }),
      }),
    };

    const deps = createFakeDeps({ ramMb: 300 });
    const origLaunch = deps.chromium.launchPersistentContext;
    deps.chromium.launchPersistentContext = async (...args) => {
      const ctx = await origLaunch(...args);
      const mainPage = ctx.pages()[0];
      mainPage.frames = () => [mainPage, childFrame];
      return ctx;
    };

    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });
    const manager = createBrowserManager(config, deps);
    const created = await manager.createSession({ mode: "ephemeral" });
    expect(created.ok).toBe(true);

    const snap = await manager.snapshot(created.value.sessionId);
    expect(snap.ok).toBe(true);
    expect(snap.value.treeText).toContain("# iframe[1]");
    expect(snap.value.treeText).toContain('button "Pay Inside Iframe" [e3]');
    expect(snap.value.refs.e3.frameIndex).toBe(1);
    expect(snap.value.refs.e3.bbox).toEqual({ x: 120, y: 230, width: 140, height: 40 });

    const clickRes = await manager.act(created.value.sessionId, { kind: "click", ref: "e3" });
    expect(clickRes.ok).toBe(true);
    expect(iframeClicks).toEqual(['[data-firulais-ref="e3"]']);

    await manager.shutdown();
  });

  it("auto-switches active page to newly opened popup tabs and restores parent on close, plus marks disabled buttons", async () => {
    const pageEvents = new EventEmitter();
    const popupEvents = new EventEmitter();
    const ctxEvents = new EventEmitter();

    const parentPage = createFakePage();
    parentPage.on = (ev, fn) => pageEvents.on(ev, fn);
    parentPage.isClosed = () => false;

    const popupPage = createFakePage();
    popupPage.url = () => "https://accounts.google.com/o/oauth2/popup";
    popupPage.title = async () => "Google Sign-In";
    popupPage.on = (ev, fn) => popupEvents.on(ev, fn);
    popupPage.isClosed = () => popupClosed;
    popupPage.evaluate = async () => ({
      nodes: [
        {
          ref: "e1",
          role: "button",
          name: "Continuar",
          tagName: "div",
          isPassword: false,
          isDisabled: true,
          value: "",
          bbox: { x: 10, y: 10, width: 120, height: 40 },
        },
      ],
      nextCounter: 2,
    });
    let popupClosed = false;
    const openPages = [parentPage];

    const deps = createFakeDeps({ ramMb: 300 });
    deps.chromium.launchPersistentContext = async () => ({
      route: vi.fn(async () => {}),
      pages: () => openPages,
      newPage: async () => parentPage,
      on: (ev, fn) => ctxEvents.on(ev, fn),
      storageState: vi.fn(async () => {}),
      close: vi.fn(async () => {}),
    });

    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });
    const manager = createBrowserManager(config, deps);
    const created = await manager.createSession({ mode: "ephemeral" });
    expect(created.ok).toBe(true);

    let pageChangeCount = 0;
    manager.subscribePageChange(created.value.sessionId, () => {
      pageChangeCount += 1;
    });

    // Simulate window.open() popup tab
    openPages.push(popupPage);
    ctxEvents.emit("page", popupPage);
    await new Promise((r) => setTimeout(r, 20));

    expect(pageChangeCount).toBe(1);
    const popupSnap = await manager.snapshot(created.value.sessionId);
    expect(popupSnap.ok).toBe(true);
    expect(popupSnap.value.url).toBe("https://accounts.google.com/o/oauth2/popup");
    expect(popupSnap.value.treeText).toContain('button "Continuar" [e1] (disabled)');
    expect(popupSnap.value.refs.e1.isDisabled).toBe(true);

    // Closing the popup restores parent page automatically
    popupClosed = true;
    openPages.pop();
    popupEvents.emit("close");
    expect(pageChangeCount).toBe(2);
    expect(manager.getSession(created.value.sessionId).currentUrl).toBe("https://example.com");

    await manager.shutdown();
  });

  it("disables WebAuthn/Passkeys via context.addInitScript and enables CDP mobile emulation on mobile viewports", async () => {
    const page = createFakePage();
    page.setViewportSize = vi.fn(async () => {});
    const initScripts = [];
    const cdpCalls = [];
    const cdpSession = {
      send: vi.fn(async (method, params) => {
        cdpCalls.push({ method, params });
      }),
      detach: vi.fn(async () => {}),
    };

    const deps = createFakeDeps({ ramMb: 300 });
    deps.chromium.launchPersistentContext = async () => ({
      addInitScript: vi.fn(async (fn) => {
        initScripts.push(fn);
      }),
      route: vi.fn(async () => {}),
      pages: () => [page],
      newPage: async () => page,
      newCDPSession: vi.fn(async () => cdpSession),
      storageState: vi.fn(async () => {}),
      close: vi.fn(async () => {}),
    });

    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
    });
    const manager = createBrowserManager(config, deps);
    const created = await manager.createSession({ mode: "ephemeral" });
    expect(created.ok).toBe(true);
    expect(initScripts).toContain(disableWebAuthnInCloudBrowser);

    // Switch to Mobile (390x844) -> enables CDP mobile + touch emulation for desktop zoom-to-fit
    const mob = await manager.setViewport(created.value.sessionId, { width: 390, height: 844, preset: "mobile" });
    expect(mob.ok).toBe(true);
    expect(cdpCalls).toContainEqual({
      method: "Emulation.setDeviceMetricsOverride",
      params: { width: 390, height: 844, deviceScaleFactor: 1, mobile: true, screenWidth: 390, screenHeight: 844 },
    });
    expect(cdpCalls).toContainEqual({
      method: "Emulation.setTouchEmulationEnabled",
      params: { enabled: true, maxTouchPoints: 5 },
    });

    // Switch back to Desktop (1280x800) -> clears mobile emulation
    const desk = await manager.setViewport(created.value.sessionId, { width: 1280, height: 800, preset: "desktop" });
    expect(desk.ok).toBe(true);
    expect(cdpCalls).toContainEqual({
      method: "Emulation.setDeviceMetricsOverride",
      params: { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false, screenWidth: 1280, screenHeight: 800 },
    });

    // Verify disableWebAuthnInCloudBrowser neutralizes window.PublicKeyCredential & rejects publicKey calls
    const prevWindow = globalThis.window;
    const prevNav = globalThis.navigator;
    const origGet = vi.fn(async () => ({ id: "pw" }));
    const fakeWindow = { PublicKeyCredential: function FakePKC() {} };
    const fakeCredentials = { get: origGet, create: vi.fn(async () => ({ id: "created" })) };
    Object.defineProperty(globalThis, "window", { value: fakeWindow, configurable: true, writable: true });
    Object.defineProperty(globalThis, "navigator", {
      value: { credentials: fakeCredentials },
      configurable: true,
      writable: true,
    });
    try {
      disableWebAuthnInCloudBrowser();
      expect(fakeWindow.PublicKeyCredential).toBeUndefined();
      await expect(fakeCredentials.get({ publicKey: { challenge: new Uint8Array([1]) } })).rejects.toMatchObject({
        name: "NotSupportedError",
      });
      await expect(fakeCredentials.create({ publicKey: { challenge: new Uint8Array([1]) } })).rejects.toMatchObject({
        name: "NotSupportedError",
      });
      // Non-WebAuthn credential requests pass through untouched
      await expect(fakeCredentials.get({ password: true })).resolves.toEqual({ id: "pw" });
      expect(origGet).toHaveBeenCalledTimes(1);
    } finally {
      Object.defineProperty(globalThis, "window", { value: prevWindow, configurable: true, writable: true });
      Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true, writable: true });
    }

    await manager.shutdown();
    expect(cdpSession.detach).toHaveBeenCalled();
  });
});
