import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import { captureAccessibleSnapshot, captureAnnotatedScreenshot, scrubSensitiveText } from "./a11y.mjs";
import { computeSnapshotDiff } from "./diff.mjs";
import { extractPageMarkdown } from "./read.mjs";
import { CHROMIUM_ANTI_SSRF_ARGS, validateNavigationUrl } from "./ssrf.mjs";

export const ProfileSlugSchema = z.string().regex(/^[a-z0-9][a-z0-9-]{1,30}$/, {
  message: "profileSlug must be lowercase alphanumeric/hyphens (2-31 chars)",
});

export const ElementRefSchema = z.string().regex(/^e[1-9]\d*$/);

export const OAuthCaptureSchema = z.object({
  prefix: z
    .string()
    .url()
    .refine((val) => {
      try {
        const u = new URL(val);
        return (
          u.protocol === "http:" &&
          (u.hostname === "127.0.0.1" || u.hostname === "localhost") &&
          Boolean(u.port)
        );
      } catch {
        return false;
      }
    }, "prefix must be an http://127.0.0.1:<port>/... or http://localhost:<port>/... loopback callback URL"),
  ttlSec: z.number().int().min(15).max(300).default(180),
});

export const CreateSessionSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("ephemeral"),
    viewport: z
      .object({
        width: z.number().int().min(320).max(1920),
        height: z.number().int().min(480).max(1200),
      })
      .optional(),
  }),
  z.object({
    mode: z.literal("persistent"),
    profileSlug: ProfileSlugSchema,
    viewport: z
      .object({
        width: z.number().int().min(320).max(1920),
        height: z.number().int().min(480).max(1200),
      })
      .optional(),
  }),
]);

export const ViewportSchema = z.object({
  width: z.number().int().min(320).max(1920),
  height: z.number().int().min(480).max(1200),
  preset: z.enum(["mobile", "desktop", "custom"]).default("custom"),
});

export const BrowserActionSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("navigate"),
    url: z.string().url(),
    waitUntil: z.enum(["domcontentloaded", "load", "networkidle"]).default("domcontentloaded"),
  }),
  z.object({
    kind: z.literal("click"),
    ref: ElementRefSchema,
    button: z.enum(["left", "right"]).default("left"),
    expectedDomDigest: z.string().min(8).optional(),
  }),
  z.object({
    kind: z.literal("fill"),
    ref: ElementRefSchema,
    value: z.string().max(4096),
    submit: z.boolean().default(false),
    expectedDomDigest: z.string().min(8).optional(),
  }),
  z.object({
    kind: z.literal("insertText"),
    text: z.string().min(1).max(4096),
  }),
  z.object({
    kind: z.literal("press"),
    key: z.string().min(1).max(32),
  }),
  z.object({
    kind: z.literal("select"),
    ref: ElementRefSchema,
    values: z.array(z.string()).min(1),
    expectedDomDigest: z.string().min(8).optional(),
  }),
  z.object({
    kind: z.literal("scroll"),
    deltaY: z.number().int().min(-4000).max(4000),
  }),
]);

export const BatchStepSchema = z.union([
  BrowserActionSchema,
  z.object({
    kind: z.literal("wait"),
    ms: z.number().int().min(50).max(5000).default(400),
  }),
]);

export const BatchActionsSchema = z.object({
  actions: z.array(BatchStepSchema).min(1).max(10),
  stopOnError: z.boolean().default(true),
  includeSnapshot: z.boolean().default(true),
});

export const UploadFileSchema = z.object({
  ref: ElementRefSchema,
  filename: z.string().min(1).max(180),
  mimeType: z.string().min(1).max(120).default("application/octet-stream"),
  // Up to 10 MB decoded (~13.4 MB base64)
  base64Data: z.string().min(1).max(14_000_000),
});

const MAX_DOWNLOAD_BYTES = 15 * 1024 * 1024;
const MAX_STORED_DOWNLOADS = 5;

function sanitizeDownloadFilename(rawName) {
  const base = path.basename(String(rawName || "download.bin"));
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
  return (cleaned || "download.bin").slice(0, 120);
}

function guessMimeFromFilename(filename) {
  const ext = path.extname(filename).toLowerCase();
  const map = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".csv": "text/csv; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".zip": "application/zip",
  };
  return map[ext] || "application/octet-stream";
}

export const CHROMIUM_HAOS_ARGS = Object.freeze([
  "--disable-dev-shm-usage",
  "--disable-gpu",
  "--renderer-process-limit=4",
  "--js-flags=--max-old-space-size=512",
  "--disable-extensions",
  "--disable-background-networking",
  "--disable-blink-features=AutomationControlled",
  "--disable-features=WebAuthenticationCableV2Support,WebAuthenticationRemoteDesktopSupport,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
  "--mute-audio",
  "--no-first-run",
  "--no-default-browser-check",
  ...CHROMIUM_ANTI_SSRF_ARGS,
]);

const PROFILE_CACHE_DIRS = Object.freeze([
  "Cache",
  "Code Cache",
  "GPUCache",
  "DawnCache",
  "DawnGraphiteCache",
  "DawnWebGPUCache",
  "GrShaderCache",
  "ShaderCache",
  "GraphiteDawnCache",
  path.join("Service Worker", "CacheStorage"),
  path.join("Service Worker", "ScriptCache"),
]);

/**
 * Prunes regenerable Chromium cache bloat inside a persistent profile directory
 * while keeping Cookies, Local Storage, IndexedDB, and storage-state.json intact
 * (inspired by browser-use SKIP_COPY). Keeps persistent profiles ~10 MB instead of 400 MB.
 */
export async function pruneProfileCaches(profileDir, fsOps = fs) {
  if (!profileDir) return { pruned: 0 };
  const roots = [profileDir, path.join(profileDir, "Default")];
  let pruned = 0;
  for (const root of roots) {
    for (const rel of PROFILE_CACHE_DIRS) {
      const target = path.join(root, rel);
      try {
        await fsOps.rm(target, { recursive: true, force: true });
        pruned += 1;
      } catch {
        // ignore missing or locked cache dirs
      }
    }
  }
  return { pruned };
}

/**
 * Injected into every page/frame before page scripts run.
 * Disables WebAuthn/Passkey APIs cleanly so Chromium never spawns an invisible
 * native C++ modal dialog over CDP screencast and sites immediately fall back
 * to TOTP / Authenticator App / SMS / push approval.
 */
export function disableWebAuthnInCloudBrowser() {
  try {
    // Reduce false-positive automation blocks on legitimate portals (banks, airlines, SSO)
    if (typeof navigator !== "undefined") {
      try {
        Object.defineProperty(Object.getPrototypeOf(navigator), "webdriver", {
          get: () => undefined,
          configurable: true,
        });
      } catch {
        try {
          Object.defineProperty(navigator, "webdriver", {
            get: () => undefined,
            configurable: true,
          });
        } catch {
          // ignore
        }
      }
    }
    if (typeof window !== "undefined" && "PublicKeyCredential" in window) {
      try {
        Object.defineProperty(window, "PublicKeyCredential", {
          value: undefined,
          configurable: true,
          writable: true,
        });
      } catch {
        try {
          if (window.PublicKeyCredential) {
            window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => false;
            window.PublicKeyCredential.isConditionalMediationAvailable = async () => false;
          }
        } catch {
          // ignore
        }
      }
    }
    if (typeof navigator !== "undefined" && navigator.credentials) {
      const creds = navigator.credentials;
      const origGet = typeof creds.get === "function" ? creds.get.bind(creds) : null;
      const origCreate = typeof creds.create === "function" ? creds.create.bind(creds) : null;
      const rejectWebAuthn = () => {
        const err =
          typeof DOMException !== "undefined"
            ? new DOMException("Passkeys and security keys are unavailable in remote cloud browser", "NotSupportedError")
            : Object.assign(new Error("Passkeys and security keys are unavailable in remote cloud browser"), {
                name: "NotSupportedError",
              });
        return Promise.reject(err);
      };
      if (origGet) {
        creds.get = function firulaisSafeGet(options) {
          if (options && typeof options === "object" && "publicKey" in options) {
            return rejectWebAuthn();
          }
          return origGet(options);
        };
      }
      if (origCreate) {
        creds.create = function firulaisSafeCreate(options) {
          if (options && typeof options === "object" && "publicKey" in options) {
            return rejectWebAuthn();
          }
          return origCreate(options);
        };
      }
    }
  } catch {
    // never break page execution
  }
}

async function defaultReadCgroupRamMb() {
  for (const file of ["/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes"]) {
    try {
      const raw = (await fs.readFile(file, "utf8")).trim();
      const bytes = Number(raw);
      if (Number.isFinite(bytes) && bytes > 0) {
        return Math.round(bytes / (1024 * 1024));
      }
    } catch {
      // Fallback below on non-Linux hosts
    }
  }
  return Math.round(process.memoryUsage().rss / (1024 * 1024));
}

async function lazyLoadPlaywrightChromium() {
  const mod = await import("playwright");
  return mod.chromium;
}

/**
 * Manages KasmVNC (Xvnc) + single active Chromium context with strict RAM limits,
 * Anti-SSRF route interception, isolated profiles, and idle auto-sleep.
 */
export function createBrowserManager(config, deps = {}) {
  const spawnFn = deps.spawnFn ?? spawn;
  const readCgroupRamMb = deps.readCgroupRamMb ?? defaultReadCgroupRamMb;
  const lookupFn = deps.lookupFn;
  const nowFn = deps.nowFn ?? (() => Date.now());
  const fsOps = deps.fsOps ?? fs;
  const getChromium = deps.chromium
    ? async () => deps.chromium
    : lazyLoadPlaywrightChromium;

  let xvncProc = null;
  let active = null; // { id, mode, profileSlug, userDataDir, status, context, page, lastRefs, createdAtMs, lastActiveAtMs }
  let wsClients = 0;

  function toSessionInfo(s) {
    if (!s) return null;
    return {
      sessionId: s.id,
      mode: s.mode,
      profileSlug: s.profileSlug,
      status: s.status,
      viewport: s.viewport,
      currentUrl: s.page?.url?.() || "about:blank",
      createdAtIso: new Date(s.createdAtMs).toISOString(),
      lastActiveAtIso: new Date(s.lastActiveAtMs).toISOString(),
    };
  }

  async function ensureXvnc() {
    if (xvncProc && !xvncProc.killed) return;
    xvncProc = spawnFn(
      "Xvnc",
      [
        ":99",
        "-geometry",
        "1280x800",
        "-depth",
        "24",
        "-disableBasicAuth",
        "-interface",
        config.xvncHost,
        "-websocketPort",
        String(config.xvncPort),
      ],
      { stdio: "ignore" }
    );
    xvncProc.on?.("exit", () => {
      xvncProc = null;
    });

    // When running real Xvnc on Linux/HAOS, wait up to 3s for the X11 socket so
    // Chromium never races Xvnc startup with "Missing X server or $DISPLAY".
    if (!deps.spawnFn && process.platform === "linux") {
      const x11Socket = "/tmp/.X11-unix/X99";
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline) {
        try {
          await fsOps.access(x11Socket);
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 100));
        }
      }
    }
  }

  function stopXvnc() {
    if (!xvncProc) return;
    try {
      xvncProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    xvncProc = null;
  }

  function resolveProfileDir(slug) {
    const validSlug = ProfileSlugSchema.parse(slug);
    const resolvedBase = path.resolve(config.profilesDir);
    const target = path.resolve(resolvedBase, validSlug);
    if (!target.startsWith(`${resolvedBase}${path.sep}`)) {
      throw new Error("Path traversal blocked");
    }
    return target;
  }

  async function createSession(rawInput) {
    const parsed = CreateSessionSchema.safeParse(rawInput);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }

    if (active) {
      return {
        ok: false,
        status: 409,
        code: "SESSION_CONFLICT",
        message: `Session ${active.id} is already active (max 1 concurrent context on HAOS)`,
      };
    }

    const cgroupMb = await readCgroupRamMb();
    if (cgroupMb > config.maxRamMb) {
      return {
        ok: false,
        status: 503,
        code: "MEMORY_PRESSURE",
        message: `Container RAM ${cgroupMb} MB exceeds limit ${config.maxRamMb} MB`,
      };
    }

    const input = parsed.data;
    let userDataDir;
    let profileSlug = null;

    if (input.mode === "persistent") {
      profileSlug = input.profileSlug;
      userDataDir = resolveProfileDir(profileSlug);
      await fsOps.mkdir(userDataDir, { recursive: true });
      // Clean stale Chromium SingletonLock if container previously crashed
      await fsOps.rm(path.join(userDataDir, "SingletonLock"), { force: true }).catch(() => {});
    } else {
      userDataDir = await fsOps.mkdtemp(path.join(os.tmpdir(), "firulais-ephem-"));
    }

    const viewport = input.viewport ?? { width: 1280, height: 800 };

    await ensureXvnc();
    const chromium = await getChromium();
    const context = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      viewport,
      env: { ...process.env, DISPLAY: ":99" },
      ignoreDefaultArgs: ["--enable-automation"],
      args: [...CHROMIUM_HAOS_ARGS],
    });

    // Disable WebAuthn/Passkey APIs across all pages & iframes so Chromium never opens
    // invisible native passkey/QR dialogs over CDP screencast and sites fall back cleanly to TOTP/SMS.
    if (typeof context.addInitScript === "function") {
      await context.addInitScript(disableWebAuthnInCloudBrowser);
    }

    // Enforce real-time Anti-SSRF on all requests and redirects,
    // with optional single-use OAuth loopback callback capture (zero socket opened to localhost).
    if (typeof context.route === "function") {
      await context.route("**/*", async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        if (reqUrl === "about:blank") {
          await route.continue();
          return;
        }

        if (
          active?.oauthCapture &&
          !active.oauthCapture.capturedUrl &&
          nowFn() <= active.oauthCapture.expiresAtMs &&
          reqUrl.startsWith(active.oauthCapture.prefix)
        ) {
          active.oauthCapture.capturedUrl = reqUrl;
          if (typeof route.fulfill === "function") {
            await route.fulfill({
              status: 200,
              contentType: "text/html; charset=utf-8",
              body: "<!doctype html><html><body><h3>Firulais captured OAuth callback</h3><p>Handing off securely to your client...</p></body></html>",
            });
          } else {
            await route.abort("blockedbyclient");
          }
          return;
        }

        const check = await validateNavigationUrl(reqUrl, {
          lookupFn,
          allowPrivateNetwork: config.allowPrivateNetwork,
        });
        if (!check.ok) {
          await route.abort("blockedbyclient");
          return;
        }
        await route.continue();
      });
    }

    const pages = typeof context.pages === "function" ? context.pages() : [];
    const page = pages[0] ?? (await context.newPage());

    const detachEmulationCdp = async (session) => {
      if (!session?.emulationCdp) return;
      const oldCdp = session.emulationCdp;
      session.emulationCdp = null;
      session.emulationPage = null;
      try {
        await oldCdp.detach?.();
      } catch {
        // ignore detach errors on closed page
      }
    };

    /**
     * Applies viewport dimensions + real mobile device emulation (`mobile: true` + touch)
     * when width <= 600px so non-responsive desktop pages (like www.facebook.com 2FA) zoom-to-fit
     * inside a phone canvas instead of clipping off the right side of the screen.
     */
    const applyViewportEmulation = async (session, targetPage, nextViewport) => {
      if (!session || !targetPage || !nextViewport) return;
      if (typeof targetPage.setViewportSize === "function") {
        await targetPage.setViewportSize(nextViewport).catch(() => {});
      }
      if (typeof session.context?.newCDPSession !== "function") return;
      const isMobile = nextViewport.width <= 600;
      try {
        if (!session.emulationCdp || session.emulationPage !== targetPage) {
          await detachEmulationCdp(session);
          session.emulationCdp = await session.context.newCDPSession(targetPage);
          session.emulationPage = targetPage;
        }
        await session.emulationCdp.send("Emulation.setDeviceMetricsOverride", {
          width: nextViewport.width,
          height: nextViewport.height,
          deviceScaleFactor: 1,
          mobile: isMobile,
          screenWidth: nextViewport.width,
          screenHeight: nextViewport.height,
        });
        await session.emulationCdp.send("Emulation.setTouchEmulationEnabled", {
          enabled: isMobile,
          maxTouchPoints: isMobile ? 5 : 1,
        });
      } catch {
        await detachEmulationCdp(session);
      }
    };

    const pageChangeListeners = new Set();
    const notifyPageChange = () => {
      for (const fn of pageChangeListeners) {
        try {
          fn();
        } catch {
          // ignore listener error
        }
      }
    };

    const recordSessionDownload = async (sessionRef, { filename, mimeType, url, writeTo }) => {
      const dlId = `dl_${randomUUID().slice(0, 10)}`;
      const safeName = sanitizeDownloadFilename(filename);
      const sessionDlDir = path.join(config.downloadsDir, sessionRef.id);
      const targetPath = path.join(sessionDlDir, `${dlId}-${safeName}`);
      try {
        await fsOps.mkdir(sessionDlDir, { recursive: true });
        await writeTo(targetPath);
        const stat = await fsOps.stat(targetPath);
        if (stat.size <= 0 || stat.size > MAX_DOWNLOAD_BYTES) {
          await fsOps.rm(targetPath, { force: true }).catch(() => {});
          return;
        }
        const record = {
          downloadId: dlId,
          filename: safeName,
          mimeType: mimeType || guessMimeFromFilename(safeName),
          sizeBytes: stat.size,
          filePath: targetPath,
          url: scrubSensitiveText(url || ""),
          downloadedAtIso: new Date(nowFn()).toISOString(),
        };
        sessionRef.downloads = [...(sessionRef.downloads || []), record];
        while (sessionRef.downloads.length > MAX_STORED_DOWNLOADS) {
          const evicted = sessionRef.downloads.shift();
          if (evicted?.filePath) {
            await fsOps.rm(evicted.filePath, { force: true }).catch(() => {});
          }
        }
      } catch {
        await fsOps.rm(targetPath, { force: true }).catch(() => {});
      }
    };

    const seenPdfResponses = new WeakSet();
    const handlePdfResponse = async (response) => {
      if (!active || !response || seenPdfResponses.has(response)) return;
      seenPdfResponses.add(response);
      const sessionRef = active;
      try {
        const status = typeof response.status === "function" ? response.status() : 0;
        if (status < 200 || status >= 300) return;
        const headers = typeof response.headers === "function" ? response.headers() : {};
        const contentType = String(headers["content-type"] || "").toLowerCase();
        if (!contentType.includes("application/pdf")) return;
        const disposition = String(headers["content-disposition"] || "");
        if (/^\s*attachment\b/i.test(disposition)) return; // handled by page.on('download')

        const matchName =
          disposition.match(/filename\*?=(?:UTF-8''|")?([^";\r\n]+)/i)?.[1]?.trim() || "";
        let fallbackName = "document.pdf";
        try {
          const parsed = new URL(response.url());
          const base = path.basename(parsed.pathname);
          if (base) fallbackName = base.toLowerCase().endsWith(".pdf") ? base : `${base}.pdf`;
        } catch {
          // keep default
        }
        const filename = matchName ? decodeURIComponent(matchName.replace(/"/g, "")) : fallbackName;
        let bodyBuf = await response.body();
        // Chromium's built-in PDF viewer replaces inline PDF navigation response.body() with a
        // 601-byte HTML <template shadowrootmode="closed"> wrapper. Re-fetch raw PDF bytes using
        // the BrowserContext's authenticated cookie jar via context.request.get().
        const isPdfMagic = (buf) =>
          Buffer.isBuffer(buf) && buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "%PDF";
        if (!isPdfMagic(bodyBuf) && typeof sessionRef.context?.request?.get === "function") {
          const directRes = await sessionRef.context.request.get(response.url(), { timeout: 20_000 });
          if (directRes.ok()) {
            bodyBuf = await directRes.body();
          }
        }
        if (!Buffer.isBuffer(bodyBuf) || bodyBuf.length === 0) return;
        await recordSessionDownload(sessionRef, {
          filename,
          mimeType: "application/pdf",
          url: typeof response.url === "function" ? response.url() : "",
          writeTo: (dest) => fsOps.writeFile(dest, bodyBuf),
        });
      } catch {
        // ignore response body errors on aborted navigations
      }
    };

    const attachPageLifecycle = (targetPage) => {
      if (typeof targetPage?.on === "function") {
        targetPage.on("crash", () => {
          if (active && active.page === targetPage) {
            active.pageCrashed = true;
          }
        });
        // Auto-handle blocking JS dialogs (alert/confirm/prompt/beforeunload) so background
        // sessions never deadlock; record scrubbed messages in recentDialogs for observability.
        targetPage.on("dialog", async (dialog) => {
          const dialogType = typeof dialog.type === "function" ? dialog.type() : "alert";
          const rawMsg = typeof dialog.message === "function" ? dialog.message() : "";
          const actionTaken = dialogType === "beforeunload" ? "accepted" : "dismissed";
          try {
            if (actionTaken === "accepted") {
              await dialog.accept?.();
            } else {
              await dialog.dismiss?.();
            }
          } catch {
            // ignore already-handled dialog
          }
          if (active) {
            active.recentDialogs = [
              ...(active.recentDialogs || []).slice(-4),
              {
                type: dialogType,
                message: scrubSensitiveText(rawMsg).slice(0, 200),
                action: actionTaken,
                atIso: new Date(nowFn()).toISOString(),
              },
            ];
          }
        });
        // Capture browser downloads into a bounded per-session tmp directory (max 15 MB, rolling 5 files)
        targetPage.on("download", async (download) => {
          if (!active) return;
          const filename =
            typeof download.suggestedFilename === "function" ? download.suggestedFilename() : "file.bin";
          await recordSessionDownload(active, {
            filename,
            mimeType: guessMimeFromFilename(sanitizeDownloadFilename(filename)),
            url: typeof download.url === "function" ? download.url() : "",
            writeTo: (dest) => download.saveAs(dest),
          });
        });

        // Also capture inline PDF responses (Content-Disposition: inline) on the page directly
        targetPage.on("response", handlePdfResponse);
        targetPage.on("close", () => {
          if (!active || active.page !== targetPage) return;
          const remaining =
            typeof active.context.pages === "function"
              ? active.context.pages().filter((p) => p !== targetPage && !p.isClosed?.())
              : [];
          if (remaining.length > 0) {
            active.page = remaining[remaining.length - 1];
            active.pageCrashed = false;
            active.lastRefs = {};
            void applyViewportEmulation(active, active.page, active.viewport);
            notifyPageChange();
          }
        });
      }
    };
    attachPageLifecycle(page);

    // Auto-switch active page to newly opened OAuth/login popups (e.g. "Sign in with Google"),
    // capture inline PDFs from popups from frame 0, and cap total open tabs to 3.
    if (typeof context.on === "function") {
      context.on("response", handlePdfResponse);
      context.on("page", async (newPage) => {
        if (!active) return;
        attachPageLifecycle(newPage);
        active.page = newPage;
        active.pageCrashed = false;
        active.lastRefs = {};
        if (active.viewport) {
          await applyViewportEmulation(active, newPage, active.viewport);
        }
        notifyPageChange();

        const currentPages = typeof context.pages === "function" ? context.pages() : [];
        if (currentPages.length > 3) {
          const oldest = currentPages.find((p) => p !== newPage);
          await oldest?.close?.().catch(() => {});
        }
      });
    }

    const now = nowFn();
    active = {
      id: `sess_${randomUUID().slice(0, 12)}`,
      mode: input.mode,
      profileSlug,
      userDataDir,
      status: "active",
      viewport,
      context,
      page,
      pageCrashed: false,
      attachCrashWatcher: attachPageLifecycle,
      applyViewportEmulation,
      detachEmulationCdp,
      emulationCdp: null,
      emulationPage: null,
      pageChangeListeners,
      lastRefs: {},
      lastSnapshot: null,
      recentDialogs: [],
      downloads: [],
      oauthCapture: null,
      createdAtMs: now,
      lastActiveAtMs: now,
    };

    if (viewport.width <= 600) {
      await applyViewportEmulation(active, page, viewport);
    }

    return { ok: true, value: toSessionInfo(active) };
  }

  function getSession(sessionId) {
    if (!active || active.id !== sessionId) return null;
    return toSessionInfo(active);
  }

  async function closeSession(sessionId) {
    if (!active || (sessionId && active.id !== sessionId)) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const closing = active;
    active = null;
    await closing.detachEmulationCdp?.(closing);
    try {
      await closing.context.close();
    } catch {
      // ignore close error
    }
    if (closing.mode === "ephemeral") {
      await fsOps.rm(closing.userDataDir, { recursive: true, force: true }).catch(() => {});
    } else if (closing.mode === "persistent") {
      await pruneProfileCaches(closing.userDataDir, fsOps).catch(() => {});
    }
    await fsOps.rm(path.join(config.downloadsDir, closing.id), { recursive: true, force: true }).catch(() => {});
    return { ok: true, value: { closedSessionId: closing.id } };
  }

  async function ensureHealthyPage() {
    if (!active) return null;
    const closed = typeof active.page?.isClosed === "function" && active.page.isClosed();
    if (active.pageCrashed || closed) {
      await active.detachEmulationCdp?.(active);
      await active.page?.close?.().catch(() => {});
      const freshPage = await active.context.newPage();
      active.page = freshPage;
      active.pageCrashed = false;
      active.lastRefs = {};
      active.attachCrashWatcher?.(freshPage);
      await active.applyViewportEmulation?.(active, freshPage, active.viewport);
    }
    return active.page;
  }

  /**
   * Waits briefly for scroll/layout transitions to settle (inspired by agent-browser scroll_settle).
   */
  async function settlePage(page, maxWaitMs = 250) {
    if (typeof page?.evaluate !== "function") return;
    try {
      await page.evaluate(
        (budgetMs) =>
          new Promise((resolve) => {
            if (typeof requestAnimationFrame !== "function") {
              resolve(true);
              return;
            }
            let lastX = window.scrollX;
            let lastY = window.scrollY;
            let stableFrames = 0;
            const deadline = Date.now() + budgetMs;
            const tick = () => {
              if (Date.now() >= deadline) {
                resolve(true);
                return;
              }
              if (window.scrollX === lastX && window.scrollY === lastY) {
                stableFrames += 1;
                if (stableFrames >= 2) {
                  resolve(true);
                  return;
                }
              } else {
                lastX = window.scrollX;
                lastY = window.scrollY;
                stableFrames = 0;
              }
              requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
          }),
        maxWaitMs
      );
    } catch {
      // ignore if page navigated or mock evaluate doesn't support it
    }
  }

  /**
   * Fast pre-click hit-test (inspired by agent-browser click_point):
   * detects disabled buttons or covering overlays/banners in <20ms instead of hanging 10s.
   */
  async function preflightClickCheck(targetFrame, ref) {
    if (typeof targetFrame?.evaluate !== "function") {
      return { ok: true };
    }
    try {
      const probe = await targetFrame.evaluate((targetRef) => {
        if (typeof document === "undefined" || typeof document.querySelector !== "function") {
          return { status: "skip" };
        }
        const el =
          (window.__firulaisRefs && window.__firulaisRefs[targetRef]) ||
          document.querySelector(`[data-firulais-ref="${targetRef}"]`);
        if (!el) return { status: "not_found" };

        const disabled =
          Boolean(el.disabled) || (el.getAttribute("aria-disabled") || "").toLowerCase() === "true";
        if (disabled) {
          const label = (el.getAttribute("aria-label") || el.innerText || el.textContent || "")
            .trim()
            .slice(0, 80);
          return { status: "disabled", label };
        }

        if (typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        }
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) {
          return { status: "hidden" };
        }
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        const root = typeof el.getRootNode === "function" ? el.getRootNode() : document;
        const hitTestFn = typeof root?.elementFromPoint === "function" ? root : document;
        if (typeof hitTestFn.elementFromPoint === "function") {
          let hit = hitTestFn.elementFromPoint(cx, cy);
          // Pierce nested shadow hosts down to deepest element at (cx, cy)
          let guard = 0;
          while (hit && hit.shadowRoot && typeof hit.shadowRoot.elementFromPoint === "function" && guard++ < 8) {
            const inner = hit.shadowRoot.elementFromPoint(cx, cy);
            if (!inner || inner === hit) break;
            hit = inner;
          }
          if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
            const blockerTag = hit.tagName ? hit.tagName.toLowerCase() : "element";
            const blockerRole = hit.getAttribute?.("role") || "";
            const blockerText = (hit.getAttribute?.("aria-label") || hit.innerText || hit.textContent || "")
              .replace(/\s+/g, " ")
              .trim()
              .slice(0, 80);
            return {
              status: "occluded",
              blocker: `<${blockerTag}${blockerRole ? ` role="${blockerRole}"` : ""}>${blockerText ? ` "${blockerText}"` : ""}`,
            };
          }
        }
        return { status: "ok" };
      }, ref);

      if (!probe || typeof probe !== "object" || !("status" in probe)) {
        return { ok: true };
      }
      if (probe.status === "disabled") {
        return {
          ok: false,
          status: 409,
          code: "ELEMENT_DISABLED",
          message: `Element [${ref}]${probe.label ? ` ("${probe.label}")` : ""} is disabled — cannot click`,
        };
      }
      if (probe.status === "occluded") {
        return {
          ok: false,
          status: 409,
          code: "ELEMENT_OCCLUDED",
          message: `Element [${ref}] is covered by ${probe.blocker || "an overlay/modal"} — dismiss the overlay first`,
        };
      }
      if (probe.status === "hidden") {
        return {
          ok: false,
          status: 409,
          code: "ELEMENT_HIDDEN",
          message: `Element [${ref}] has zero size or is hidden`,
        };
      }
      return { ok: true };
    } catch {
      return { ok: true };
    }
  }

  async function snapshot(sessionId, { settle = true } = {}) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();
    if (settle) {
      await settlePage(page, 200);
    }
    const snap = await captureAccessibleSnapshot(page);
    const diff = computeSnapshotDiff(active.lastSnapshot, snap);
    active.lastRefs = snap.refs;
    active.lastSnapshot = { url: snap.url, title: snap.title, refs: snap.refs };
    return {
      ok: true,
      value: {
        sessionId: active.id,
        backend: "haos-firulais",
        ...snap,
        diff,
        recentDialogs: active.recentDialogs || [],
      },
    };
  }

  async function read(sessionId, { maxChars = 12_000 } = {}) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();
    await settlePage(page, 200);
    const doc = await extractPageMarkdown(page, { maxChars });
    return {
      ok: true,
      value: {
        sessionId: active.id,
        backend: "haos-firulais",
        ...doc,
      },
    };
  }

  async function screenshot(sessionId, highlightRefs = []) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();
    const shot = await captureAnnotatedScreenshot(page, {
      highlightRefs,
      refs: active.lastRefs,
    });
    return {
      ok: true,
      value: {
        sessionId: active.id,
        ...shot,
      },
    };
  }

  async function act(sessionId, rawAction, { bypassHitlPause = false } = {}) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }

    const parsed = BrowserActionSchema.safeParse(rawAction);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_ACTION",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }

    const action = parsed.data;

    // Allow human clipboard/2FA insertText even while paused for takeover; block agent actions
    if (active.status === "paused_hitl" && !bypassHitlPause && action.kind !== "insertText") {
      return {
        ok: false,
        status: 409,
        code: "SESSION_PAUSED_HITL",
        message: "Session is paused for HITL/human takeover",
      };
    }

    // Anti-drift DOM digest check for ref-based mutations
    if ("expectedDomDigest" in action && action.expectedDomDigest && "ref" in action) {
      const currentDigest = active.lastRefs?.[action.ref]?.domDigest;
      if (!currentDigest || currentDigest !== action.expectedDomDigest) {
        return {
          ok: false,
          status: 409,
          code: "STALE_DOM_DIGEST",
          message: `Element [${action.ref}] changed since snapshot — aborting action`,
        };
      }
    }

    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();

    const resolveRefFrame = (ref) => {
      const meta = active.lastRefs?.[ref];
      const frames = typeof page.frames === "function" ? page.frames() : [page];
      return meta && typeof meta.frameIndex === "number" && frames[meta.frameIndex]
        ? frames[meta.frameIndex]
        : page;
    };

    const resolveRefTarget = (ref) => {
      const targetFrame = resolveRefFrame(ref);
      return targetFrame.locator(`[data-firulais-ref="${ref}"]`).first();
    };

    const withTargetHandle = async (ref, fn) => {
      const meta = active.lastRefs?.[ref];
      const targetFrame = resolveRefFrame(ref);
      if (meta?.inShadowDom && typeof targetFrame.evaluateHandle === "function") {
        const jsHandle = await targetFrame.evaluateHandle(
          (targetRef) => (window.__firulaisRefs ? window.__firulaisRefs[targetRef] || null : null),
          ref
        );
        const elHandle = typeof jsHandle?.asElement === "function" ? jsHandle.asElement() : null;
        if (elHandle) {
          try {
            return await fn(elHandle);
          } finally {
            await jsHandle.dispose?.().catch(() => {});
          }
        }
        await jsHandle?.dispose?.().catch(() => {});
      }
      return fn(resolveRefTarget(ref));
    };

    switch (action.kind) {
      case "navigate": {
        const check = await validateNavigationUrl(action.url, {
          lookupFn,
          allowPrivateNetwork: config.allowPrivateNetwork,
        });
        if (!check.ok) {
          return {
            ok: false,
            status: 403,
            code: "SSRF_BLOCKED",
            message: check.reason,
          };
        }
        try {
          await page.goto(check.url, { waitUntil: action.waitUntil, timeout: 25_000 });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/Page crashed|Target closed/i.test(msg)) {
            active.pageCrashed = true;
            const recoveredPage = await ensureHealthyPage();
            await recoveredPage.goto(check.url, { waitUntil: action.waitUntil, timeout: 25_000 });
            return { ok: true, value: { url: recoveredPage.url(), recoveredFromCrash: true } };
          }
          throw err;
        }
        return { ok: true, value: { url: page.url() } };
      }

      case "click": {
        const targetFrame = resolveRefFrame(action.ref);
        const preflight = await preflightClickCheck(targetFrame, action.ref);
        if (!preflight.ok) {
          return preflight;
        }
        await withTargetHandle(action.ref, (target) =>
          target.click({ button: action.button, timeout: 10_000 })
        );
        return { ok: true, value: { url: page.url() } };
      }

      case "fill": {
        await withTargetHandle(action.ref, (target) => target.fill(action.value, { timeout: 10_000 }));
        if (action.submit) {
          await page.keyboard.press("Enter");
        }
        return { ok: true, value: { url: page.url() } };
      }

      case "insertText": {
        await page.keyboard.insertText(action.text);
        return { ok: true, value: { url: page.url() } };
      }

      case "press": {
        await page.keyboard.press(action.key);
        return { ok: true, value: { url: page.url() } };
      }

      case "select": {
        await withTargetHandle(action.ref, (target) =>
          target.selectOption(action.values, { timeout: 10_000 })
        );
        return { ok: true, value: { url: page.url() } };
      }

      case "scroll": {
        await page.mouse.wheel(0, action.deltaY);
        return { ok: true, value: { url: page.url() } };
      }
    }
  }

  /**
   * Executes a bounded sequence of up to 10 actions in a single round-trip (inspired by agent-browser batch),
   * short-circuiting on error/occlusion/HITL and returning a post-batch snapshot + semantic diff.
   */
  async function batch(sessionId, rawBatch, { bypassHitlPause = false } = {}) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }

    const parsed = BatchActionsSchema.safeParse(rawBatch);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_BATCH",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }

    const { actions, stopOnError, includeSnapshot } = parsed.data;
    if (active.status === "paused_hitl" && !bypassHitlPause) {
      return {
        ok: false,
        status: 409,
        code: "SESSION_PAUSED_HITL",
        message: "Session is paused for HITL/human takeover",
      };
    }

    const stepResults = [];
    let stoppedEarly = false;

    for (let i = 0; i < actions.length; i++) {
      const step = actions[i];
      if (step.kind === "wait") {
        await new Promise((r) => setTimeout(r, step.ms));
        stepResults.push({ index: i, kind: "wait", ok: true, ms: step.ms });
        continue;
      }

      const res = await act(sessionId, step, { bypassHitlPause });
      if (!res.ok) {
        stepResults.push({
          index: i,
          kind: step.kind,
          ok: false,
          code: res.code,
          message: res.message,
        });
        if (stopOnError) {
          stoppedEarly = true;
          break;
        }
      } else {
        stepResults.push({
          index: i,
          kind: step.kind,
          ok: true,
          url: res.value?.url,
        });
      }
    }

    let postSnapshot = null;
    if (includeSnapshot && active && active.id === sessionId) {
      const snapRes = await snapshot(sessionId);
      if (snapRes.ok) {
        postSnapshot = snapRes.value;
      }
    }

    return {
      ok: true,
      value: {
        sessionId,
        completedCount: stepResults.filter((s) => s.ok).length,
        totalRequested: actions.length,
        stoppedEarly,
        steps: stepResults,
        snapshot: postSnapshot,
      },
    };
  }

  function listDownloads(sessionId) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const items = (active.downloads || []).map(({ filePath: _hidden, ...meta }) => meta);
    return {
      ok: true,
      value: {
        sessionId,
        downloads: items,
      },
    };
  }

  async function getDownload(sessionId, downloadId) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const match = (active.downloads || []).find((d) => d.downloadId === downloadId);
    if (!match) {
      return { ok: false, status: 404, code: "DOWNLOAD_NOT_FOUND", message: "Download not found" };
    }
    try {
      const buf = await fsOps.readFile(match.filePath);
      const { filePath: _hidden, ...meta } = match;
      return {
        ok: true,
        value: {
          ...meta,
          base64Data: buf.toString("base64"),
          buffer: buf,
        },
      };
    } catch {
      return { ok: false, status: 404, code: "DOWNLOAD_MISSING", message: "Download file no longer exists" };
    }
  }

  async function uploadFile(sessionId, rawInput, { bypassHitlPause = false } = {}) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    if (active.status === "paused_hitl" && !bypassHitlPause) {
      return {
        ok: false,
        status: 409,
        code: "SESSION_PAUSED_HITL",
        message: "Session is paused for HITL/human takeover",
      };
    }
    const parsed = UploadFileSchema.safeParse(rawInput);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_UPLOAD",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }

    const { ref, filename, mimeType, base64Data } = parsed.data;
    const buffer = Buffer.from(base64Data, "base64");
    if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_UPLOAD_SIZE",
        message: "Decoded file must be between 1 byte and 10 MB",
      };
    }

    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();
    const safeName = sanitizeDownloadFilename(filename);
    const meta = active.lastRefs?.[ref];
    const frames = typeof page.frames === "function" ? page.frames() : [page];
    const targetFrame =
      meta && typeof meta.frameIndex === "number" && frames[meta.frameIndex] ? frames[meta.frameIndex] : page;

    const filePayload = { name: safeName, mimeType, buffer };
    if (meta?.inShadowDom && typeof targetFrame.evaluateHandle === "function") {
      const jsHandle = await targetFrame.evaluateHandle(
        (targetRef) => (window.__firulaisRefs ? window.__firulaisRefs[targetRef] || null : null),
        ref
      );
      const elHandle = typeof jsHandle?.asElement === "function" ? jsHandle.asElement() : null;
      if (elHandle && typeof elHandle.setInputFiles === "function") {
        try {
          await elHandle.setInputFiles(filePayload);
        } finally {
          await jsHandle.dispose?.().catch(() => {});
        }
        return { ok: true, value: { ref, filename: safeName, sizeBytes: buffer.length, url: page.url() } };
      }
      await jsHandle?.dispose?.().catch(() => {});
    }

    const locator = targetFrame.locator(`[data-firulais-ref="${ref}"]`).first();
    await locator.setInputFiles(filePayload);
    return { ok: true, value: { ref, filename: safeName, sizeBytes: buffer.length, url: page.url() } };
  }

  async function pause(sessionId) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    active.status = "paused_hitl";
    active.lastActiveAtMs = nowFn();
    return { ok: true, value: toSessionInfo(active) };
  }

  async function resume(sessionId) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    if (active.mode === "persistent" && typeof active.context.storageState === "function") {
      await active.context
        .storageState({ path: path.join(active.userDataDir, "storage-state.json") })
        .catch(() => {});
    }
    active.status = "active";
    active.lastActiveAtMs = nowFn();
    return { ok: true, value: toSessionInfo(active) };
  }

  function armOAuthCapture(sessionId, rawInput) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const parsed = OAuthCaptureSchema.safeParse(rawInput);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_OAUTH_PREFIX",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }
    const expiresAtMs = nowFn() + parsed.data.ttlSec * 1000;
    active.oauthCapture = {
      prefix: parsed.data.prefix,
      expiresAtMs,
      capturedUrl: null,
    };
    active.lastActiveAtMs = nowFn();
    return {
      ok: true,
      value: {
        armed: true,
        prefix: parsed.data.prefix,
        expiresAtIso: new Date(expiresAtMs).toISOString(),
      },
    };
  }

  function consumeOAuthCapture(sessionId) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const cap = active.oauthCapture;
    if (!cap) {
      return { ok: true, value: { captured: false, callbackUrl: null } };
    }
    if (nowFn() > cap.expiresAtMs && !cap.capturedUrl) {
      active.oauthCapture = null;
      return { ok: true, value: { captured: false, expired: true, callbackUrl: null } };
    }
    if (!cap.capturedUrl) {
      return { ok: true, value: { captured: false, callbackUrl: null } };
    }
    // Single-use consume: wipe immediately from volatile memory
    const callbackUrl = cap.capturedUrl;
    active.oauthCapture = null;
    active.lastActiveAtMs = nowFn();
    return { ok: true, value: { captured: true, callbackUrl } };
  }

  async function setViewport(sessionId, rawInput) {
    if (!active || active.id !== sessionId) {
      return { ok: false, status: 404, code: "SESSION_NOT_FOUND", message: "Session not found" };
    }
    const parsed = ViewportSchema.safeParse(rawInput);
    if (!parsed.success) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_VIEWPORT",
        message: parsed.error.issues.map((i) => i.message).join("; "),
      };
    }
    const page = await ensureHealthyPage();
    const next = { width: parsed.data.width, height: parsed.data.height };
    await active.applyViewportEmulation(active, page, next);
    active.viewport = next;
    active.lastActiveAtMs = nowFn();
    return { ok: true, value: toSessionInfo(active) };
  }

  /**
   * Starts a live CDP JPEG screencast on the active page (zero bytes when idle, ~15-24fps on activity).
   * Returns a stop() cleanup function.
   */
  async function attachScreencast(sessionId, onFrame, opts = {}) {
    if (!active || active.id !== sessionId) {
      return null;
    }
    const page = await ensureHealthyPage();
    if (typeof active.context.newCDPSession !== "function") {
      return {
        stop: async () => {},
        pushInitialFrame: async () => {},
      };
    }

    const cdp = await active.context.newCDPSession(page);
    let stopped = false;

    const quality = opts.quality ?? 72;
    const maxWidth = opts.maxWidth ?? active.viewport?.width ?? 1280;
    const maxHeight = opts.maxHeight ?? active.viewport?.height ?? 800;

    cdp.on("Page.screencastFrame", async (params) => {
      if (stopped) return;
      try {
        await cdp.send("Page.screencastFrameAck", { sessionId: params.sessionId });
      } catch {
        // ignore ack race on disconnect
      }
      if (!stopped && active && active.id === sessionId) {
        onFrame({
          data: params.data,
          width: params.metadata?.deviceWidth || active.viewport?.width || 1280,
          height: params.metadata?.deviceHeight || active.viewport?.height || 800,
          url: page.url(),
        });
      }
    });

    await cdp.send("Page.startScreencast", {
      format: "jpeg",
      quality,
      maxWidth,
      maxHeight,
      everyNthFrame: 1,
    });

    const pushInitialFrame = async () => {
      if (stopped) return;
      try {
        const buf = await page.screenshot({ type: "jpeg", quality });
        if (!stopped) {
          onFrame({
            data: buf.toString("base64"),
            width: active?.viewport?.width ?? 1280,
            height: active?.viewport?.height ?? 800,
            url: page.url(),
          });
        }
      } catch {
        // ignore initial frame error
      }
    };

    const stop = async () => {
      if (stopped) return;
      stopped = true;
      try {
        await cdp.send("Page.stopScreencast");
      } catch {
        // ignore
      }
      try {
        await cdp.detach();
      } catch {
        // ignore
      }
    };

    return { stop, pushInitialFrame };
  }

  /**
   * Executes low-latency human pointer/touch/keyboard input coming from the live canvas WS.
   */
  async function dispatchLiveInput(sessionId, evt) {
    if (!active || active.id !== sessionId) {
      return { ok: false, code: "SESSION_NOT_FOUND" };
    }
    active.lastActiveAtMs = nowFn();
    const page = await ensureHealthyPage();
    const vw = active.viewport?.width ?? 1280;
    const vh = active.viewport?.height ?? 800;
    const clampX = (n) => Math.max(0, Math.min(vw - 1, Math.round(Number(n) || 0)));
    const clampY = (n) => Math.max(0, Math.min(vh - 1, Math.round(Number(n) || 0)));

    switch (evt?.type) {
      case "click": {
        const x = clampX(evt.x);
        const y = clampY(evt.y);
        await page.mouse.click(x, y, { button: evt.button === "right" ? "right" : "left" });
        return { ok: true };
      }
      case "dblclick": {
        await page.mouse.dblclick(clampX(evt.x), clampY(evt.y));
        return { ok: true };
      }
      case "move": {
        await page.mouse.move(clampX(evt.x), clampY(evt.y));
        return { ok: true };
      }
      case "wheel": {
        const dx = Math.max(-2000, Math.min(2000, Math.round(Number(evt.deltaX) || 0)));
        const dy = Math.max(-2000, Math.min(2000, Math.round(Number(evt.deltaY) || 0)));
        await page.mouse.wheel(dx, dy);
        return { ok: true };
      }
      case "insertText": {
        if (typeof evt.text === "string" && evt.text.length > 0 && evt.text.length <= 4096) {
          await page.keyboard.insertText(evt.text);
        }
        return { ok: true };
      }
      case "key": {
        if (typeof evt.key === "string" && evt.key.length > 0 && evt.key.length <= 32) {
          await page.keyboard.press(evt.key);
        }
        return { ok: true };
      }
      default:
        return { ok: false, code: "UNKNOWN_INPUT_TYPE" };
    }
  }

  function subscribePageChange(sessionId, listener) {
    if (!active || active.id !== sessionId) return () => {};
    active.pageChangeListeners.add(listener);
    return () => {
      active?.pageChangeListeners?.delete(listener);
    };
  }

  function onWsClientConnect() {
    wsClients += 1;
    if (active) active.lastActiveAtMs = nowFn();
  }

  function onWsClientDisconnect() {
    wsClients = Math.max(0, wsClients - 1);
    if (active) active.lastActiveAtMs = nowFn();
  }

  async function tickIdle() {
    const now = nowFn();
    if (wsClients > 0) return { slept: false, reason: "ws_connected" };

    if (active) {
      if (active.status === "paused_hitl") {
        return { slept: false, reason: "paused_hitl" };
      }
      const idleMs = now - active.lastActiveAtMs;
      const ephemeralExpired =
        active.mode === "ephemeral" && now - active.createdAtMs >= config.ephemeralTtlSec * 1000;

      if (idleMs >= config.idleSleepSec * 1000 || ephemeralExpired) {
        await closeSession(active.id);
        stopXvnc();
        return { slept: true, reason: ephemeralExpired ? "ephemeral_ttl" : "idle_timeout" };
      }
      return { slept: false, reason: "active" };
    }

    if (xvncProc) {
      stopXvnc();
      return { slept: true, reason: "xvnc_orphan_stopped" };
    }

    return { slept: false, reason: "already_sleeping" };
  }

  async function listProfiles() {
    try {
      const entries = await fsOps.readdir(config.profilesDir, { withFileTypes: true });
      const profiles = entries
        .filter((e) => e.isDirectory() && ProfileSlugSchema.safeParse(e.name).success)
        .map((e) => ({
          slug: e.name,
          inUse: active?.profileSlug === e.name,
        }));
      return { ok: true, value: profiles };
    } catch {
      return { ok: true, value: [] };
    }
  }

  async function purgeProfile(slug) {
    const parsed = ProfileSlugSchema.safeParse(slug);
    if (!parsed.success) {
      return { ok: false, status: 400, code: "INVALID_SLUG", message: "Invalid profile slug" };
    }
    if (active?.profileSlug === parsed.data) {
      return {
        ok: false,
        status: 409,
        code: "PROFILE_IN_USE",
        message: "Cannot purge an active profile; close the session first",
      };
    }
    const target = resolveProfileDir(parsed.data);
    await fsOps.rm(target, { recursive: true, force: true });
    return { ok: true, value: { purged: parsed.data } };
  }

  async function getHealth() {
    const rssMb = Math.round(process.memoryUsage().rss / (1024 * 1024));
    const cgroupMb = await readCgroupRamMb();
    const ratio = cgroupMb / config.maxRamMb;
    const pressureLevel = ratio >= 0.85 ? "CRITICAL" : ratio >= 0.7 ? "WARN" : "NORMAL";

    return {
      ok: true,
      rssMb,
      cgroupMb,
      maxRamMb: config.maxRamMb,
      pressureLevel,
      xvncRunning: Boolean(xvncProc && !xvncProc.killed),
      wsClients,
      activeSessions: active ? 1 : 0,
      activeSession: toSessionInfo(active),
    };
  }

  async function shutdown() {
    if (active) {
      await closeSession(active.id);
    }
    stopXvnc();
  }

  return {
    createSession,
    getSession,
    closeSession,
    snapshot,
    read,
    screenshot,
    act,
    batch,
    listDownloads,
    getDownload,
    uploadFile,
    pause,
    resume,
    armOAuthCapture,
    consumeOAuthCapture,
    setViewport,
    attachScreencast,
    dispatchLiveInput,
    subscribePageChange,
    onWsClientConnect,
    onWsClientDisconnect,
    tickIdle,
    listProfiles,
    purgeProfile,
    getHealth,
    shutdown,
  };
}
