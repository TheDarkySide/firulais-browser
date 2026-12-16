import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import WebSocket, { WebSocketServer } from "ws";
import { loadConfig } from "./config.mjs";
import { createAuthenticator } from "./auth.mjs";
import { createBrowserManager } from "./browser-manager.mjs";
import { renderStandaloneUiHtml } from "./standalone-ui.mjs";

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const MAX_UPLOAD_BODY_BYTES = 15 * 1024 * 1024; // 15 MB for base64 file uploads
const RFB_KEY_EVENT = 4;
const RFB_POINTER_EVENT = 5;
const ICON_CANDIDATE_PATHS = [
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../assets/firulais-icon.png"),
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../../icon.png"),
];

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;

    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error("Payload too large"), { status: 413, code: "PAYLOAD_TOO_LARGE" }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { status: 400, code: "INVALID_JSON" }));
      }
    });

    req.on("error", (err) => reject(err));
  });
}

function rejectUpgrade(socket, status, message) {
  socket.write(
    `HTTP/1.1 ${status} ${message}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n${message}`
  );
  socket.destroy();
}

/**
 * Determines whether a client-to-server RFB frame should be dropped in viewOnly mode.
 * @param {Buffer | Uint8Array | ArrayBuffer} data
 */
export function isRfbInputEvent(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length === 0) return false;
  return buf[0] === RFB_KEY_EVENT || buf[0] === RFB_POINTER_EVENT;
}

/**
 * Creates the unified Firulais HTTP REST (:8787/v1/*) + KasmVNC WebSocket (/ws/live) app.
 */
export function createApp({ config, manager, authenticator, createUpstreamWs } = {}) {
  const resolvedConfig = config ?? loadConfig();
  const auth = authenticator ?? createAuthenticator(resolvedConfig);
  const browserManager = manager ?? createBrowserManager(resolvedConfig);
  const openUpstreamWs =
    createUpstreamWs ??
    ((url) => new WebSocket(url, { perMessageDeflate: false }));

  const wss = new WebSocketServer({ noServer: true });

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      const { pathname } = urlObj;
      const method = (req.method || "GET").toUpperCase();

      // Minimal unauthenticated liveness probe
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, { ok: true, service: "firulais" });
        return;
      }

      // Optional Standalone Live Touch Canvas UI (disabled by default; ENABLE_STANDALONE_UI=true)
      if (resolvedConfig.enableStandaloneUi && method === "GET" && pathname === "/") {
        const html = renderStandaloneUiHtml({ authMode: resolvedConfig.authMode });
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(html);
        return;
      }

      if (resolvedConfig.enableStandaloneUi && method === "GET" && pathname === "/firulais-icon.png") {
        for (const p of ICON_CANDIDATE_PATHS) {
          try {
            const img = await fs.readFile(p);
            res.writeHead(200, {
              "content-type": "image/png",
              "cache-control": "public, max-age=86400",
            });
            res.end(img);
            return;
          } catch {
            // try next candidate
          }
        }
        sendJson(res, 404, { ok: false, error: { code: "NOT_FOUND", message: "Icon not found" } });
        return;
      }

      if (!pathname.startsWith("/v1/")) {
        sendJson(res, 404, { ok: false, error: { code: "NOT_FOUND", message: "Route not found" } });
        return;
      }

      const authResult = await auth.authenticate(req, urlObj, { isWs: false });
      if (!authResult.ok) {
        sendJson(res, authResult.status, {
          ok: false,
          error: { code: authResult.code, message: authResult.message },
        });
        return;
      }

      // GET /v1/health
      if (method === "GET" && pathname === "/v1/health") {
        const health = await browserManager.getHealth();
        sendJson(res, 200, { ok: true, value: health });
        return;
      }

      // POST /v1/sessions
      if (method === "POST" && pathname === "/v1/sessions") {
        const body = await readJsonBody(req);
        const result = await browserManager.createSession(body);
        if (!result.ok) {
          sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
          return;
        }
        sendJson(res, 201, { ok: true, value: result.value });
        return;
      }

      // GET /v1/profiles
      if (method === "GET" && pathname === "/v1/profiles") {
        const result = await browserManager.listProfiles();
        sendJson(res, 200, { ok: true, value: result.value });
        return;
      }

      // DELETE /v1/profiles/:slug
      const profileMatch = pathname.match(/^\/v1\/profiles\/([^/]+)$/);
      if (profileMatch && method === "DELETE") {
        const result = await browserManager.purgeProfile(decodeURIComponent(profileMatch[1]));
        if (!result.ok) {
          sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
          return;
        }
        sendJson(res, 200, { ok: true, value: result.value });
        return;
      }

      // /v1/sessions/:id[/:action[/:subaction]]
      const sessionMatch = pathname.match(/^\/v1\/sessions\/([^/]+)(?:\/([^/]+)(?:\/([^/]+))?)?$/);
      if (sessionMatch) {
        const sessionId = decodeURIComponent(sessionMatch[1]);
        const subRoute = sessionMatch[2];
        const subAction = sessionMatch[3];

        if (!subRoute && method === "GET") {
          const session = browserManager.getSession(sessionId);
          if (!session) {
            sendJson(res, 404, { ok: false, error: { code: "SESSION_NOT_FOUND", message: "Session not found" } });
            return;
          }
          sendJson(res, 200, { ok: true, value: session });
          return;
        }

        if (!subRoute && method === "DELETE") {
          const result = await browserManager.closeSession(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "snapshot" && method === "GET") {
          const result = await browserManager.snapshot(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "read" && method === "GET") {
          const maxCharsParam = Number(urlObj.searchParams.get("maxChars"));
          const maxChars = Number.isFinite(maxCharsParam) && maxCharsParam > 0 ? maxCharsParam : 12_000;
          const result = await browserManager.read(sessionId, { maxChars });
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "screenshot" && method === "GET") {
          const rawHighlight = urlObj.searchParams.get("highlight") || "";
          const highlightRefs = rawHighlight
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
          const result = await browserManager.screenshot(sessionId, highlightRefs);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "act" && !subAction && method === "POST") {
          const body = await readJsonBody(req);
          const bypassHitlPause = body?.bypassHitlPause === true;
          const result = await browserManager.act(sessionId, body, { bypassHitlPause });
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "batch" && !subAction && method === "POST") {
          const body = await readJsonBody(req);
          const bypassHitlPause = body?.bypassHitlPause === true;
          const result = await browserManager.batch(sessionId, body, { bypassHitlPause });
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "downloads" && !subAction && method === "GET") {
          const result = browserManager.listDownloads(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "downloads" && subAction && method === "GET") {
          const dlId = decodeURIComponent(subAction);
          const result = await browserManager.getDownload(sessionId, dlId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          if (urlObj.searchParams.get("raw") === "1") {
            res.writeHead(200, {
              "content-type": result.value.mimeType || "application/octet-stream",
              "content-disposition": `attachment; filename="${result.value.filename}"`,
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
            });
            res.end(result.value.buffer);
            return;
          }
          const { buffer: _buf, ...jsonPayload } = result.value;
          sendJson(res, 200, { ok: true, value: jsonPayload });
          return;
        }

        if (subRoute === "upload" && !subAction && method === "POST") {
          const body = await readJsonBody(req, MAX_UPLOAD_BODY_BYTES);
          const bypassHitlPause = body?.bypassHitlPause === true;
          const result = await browserManager.uploadFile(sessionId, body, { bypassHitlPause });
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "pause" && method === "POST") {
          const result = await browserManager.pause(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "resume" && !subAction && method === "POST") {
          const result = await browserManager.resume(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "oauth-capture" && !subAction && method === "POST") {
          const body = await readJsonBody(req);
          const result = browserManager.armOAuthCapture(sessionId, body);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "oauth-capture" && subAction === "consume" && method === "POST") {
          const result = browserManager.consumeOAuthCapture(sessionId);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }

        if (subRoute === "viewport" && !subAction && method === "POST") {
          const body = await readJsonBody(req);
          const result = await browserManager.setViewport(sessionId, body);
          if (!result.ok) {
            sendJson(res, result.status, { ok: false, error: { code: result.code, message: result.message } });
            return;
          }
          sendJson(res, 200, { ok: true, value: result.value });
          return;
        }
      }

      sendJson(res, 404, { ok: false, error: { code: "NOT_FOUND", message: "Route not found" } });
    } catch (err) {
      const status = err?.status && Number.isInteger(err.status) ? err.status : 500;
      const code = err?.code || "INTERNAL_ERROR";
      sendJson(res, status, {
        ok: false,
        error: { code, message: err?.message || "Internal server error" },
      });
    }
  });

  // WebSocket Live View Proxy: /ws/live?sid=<id>&viewOnly=<0|1>
  server.on("upgrade", async (req, socket, head) => {
    try {
      const urlObj = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      if (urlObj.pathname !== "/ws/live") {
        rejectUpgrade(socket, 404, "Not Found");
        return;
      }

      const authResult = await auth.authenticate(req, urlObj, { isWs: true });
      if (!authResult.ok) {
        rejectUpgrade(socket, authResult.status, authResult.code);
        return;
      }

      const sid = urlObj.searchParams.get("sid");
      const session = sid ? browserManager.getSession(sid) : null;
      if (!session) {
        rejectUpgrade(socket, 404, "Session Not Found");
        return;
      }

      const requestedViewOnly = urlObj.searchParams.get("viewOnly") === "1";
      const wsMode = urlObj.searchParams.get("mode") || "rfb";

      wss.handleUpgrade(req, socket, head, (clientWs) => {
        browserManager.onWsClientConnect();

        if (wsMode === "cdp") {
          let closed = false;
          let screencast = null;
          let unsubscribePageChange = () => {};

          const sendSafe = (obj) => {
            if (!closed && clientWs.readyState === WebSocket.OPEN) {
              clientWs.send(JSON.stringify(obj));
            }
          };

          const startStream = async () => {
            if (screencast) {
              await screencast.stop();
              screencast = null;
            }
            const current = browserManager.getSession(sid);
            if (!current || closed) return;
            sendSafe({
              type: "state",
              session: current,
              viewOnly: requestedViewOnly || current.status === "active",
            });
            screencast = await browserManager.attachScreencast(sid, (frame) => {
              sendSafe({
                type: "frame",
                mimeType: "image/jpeg",
                data: frame.data,
                width: frame.width,
                height: frame.height,
                url: frame.url,
              });
            });
            await screencast?.pushInitialFrame?.();
          };

          if (typeof browserManager.subscribePageChange === "function") {
            unsubscribePageChange = browserManager.subscribePageChange(sid, () => {
              if (!closed) {
                void startStream().catch(() => {});
              }
            });
          }

          void startStream().catch((err) => {
            sendSafe({ type: "error", message: err instanceof Error ? err.message : String(err) });
          });

          const cleanupCdp = async () => {
            if (closed) return;
            closed = true;
            unsubscribePageChange();
            browserManager.onWsClientDisconnect();
            if (screencast) {
              const s = screencast;
              screencast = null;
              await s.stop().catch(() => {});
            }
            if (clientWs.readyState === WebSocket.OPEN) clientWs.close();
          };

          clientWs.on("message", async (raw) => {
            if (closed) return;
            let msg;
            try {
              msg = JSON.parse(raw.toString("utf8"));
            } catch {
              return;
            }

            if (msg?.type === "ping") {
              sendSafe({ type: "pong", ts: Date.now() });
              return;
            }

            if (msg?.type === "refresh") {
              await screencast?.pushInitialFrame?.();
              return;
            }

            const liveSession = browserManager.getSession(sid);
            if (!liveSession) {
              sendSafe({ type: "closed", reason: "SESSION_NOT_FOUND" });
              await cleanupCdp();
              return;
            }

            if (msg?.type === "resize") {
              const resized = await browserManager.setViewport(sid, {
                width: msg.width,
                height: msg.height,
                preset: msg.preset || "custom",
              });
              if (resized.ok) {
                await startStream();
              }
              return;
            }

            const enforceViewOnly = requestedViewOnly || liveSession.status === "active";
            if (enforceViewOnly) {
              sendSafe({ type: "locked", reason: "AGENT_RUNNING" });
              return;
            }

            try {
              await browserManager.dispatchLiveInput(sid, msg);
              // Push quick refresh frame for low-activity pages (e.g. caret/focus changes)
              setTimeout(() => {
                void screencast?.pushInitialFrame?.();
              }, 80);
            } catch (err) {
              sendSafe({ type: "error", message: err instanceof Error ? err.message : String(err) });
            }
          });

          clientWs.on("close", () => void cleanupCdp());
          clientWs.on("error", () => void cleanupCdp());
          return;
        }

        const upstreamUrl = `ws://${resolvedConfig.xvncHost}:${resolvedConfig.xvncPort}/websockify`;
        const upstreamWs = openUpstreamWs(upstreamUrl);
        const pendingToUpstream = [];

        let closed = false;
        const cleanup = () => {
          if (closed) return;
          closed = true;
          pendingToUpstream.length = 0;
          browserManager.onWsClientDisconnect();
          if (clientWs.readyState === WebSocket.OPEN) clientWs.close();
          if (upstreamWs.readyState === WebSocket.OPEN || upstreamWs.readyState === WebSocket.CONNECTING) {
            upstreamWs.close();
          }
        };

        const flushPending = () => {
          while (pendingToUpstream.length > 0 && upstreamWs.readyState === WebSocket.OPEN) {
            const item = pendingToUpstream.shift();
            upstreamWs.send(item.data, { binary: item.isBinary });
          }
        };

        upstreamWs.on("open", flushPending);

        clientWs.on("message", (data, isBinary) => {
          const liveSession = browserManager.getSession(sid);
          const enforceViewOnly = requestedViewOnly || liveSession?.status === "active";
          if (enforceViewOnly && isRfbInputEvent(data)) {
            // Drop RFB KeyEvent (4) and PointerEvent (5) while agent owns control
            return;
          }
          if (upstreamWs.readyState === WebSocket.OPEN) {
            upstreamWs.send(data, { binary: isBinary });
          } else if (upstreamWs.readyState === WebSocket.CONNECTING && pendingToUpstream.length < 64) {
            pendingToUpstream.push({ data, isBinary });
          }
        });

        upstreamWs.on("message", (data, isBinary) => {
          if (clientWs.readyState === WebSocket.OPEN) {
            clientWs.send(data, { binary: isBinary });
          }
        });

        clientWs.on("close", cleanup);
        clientWs.on("error", cleanup);
        upstreamWs.on("close", cleanup);
        upstreamWs.on("error", cleanup);
      });
    } catch {
      rejectUpgrade(socket, 500, "Internal Error");
    }
  });

  return { server, wss, manager: browserManager };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const config = loadConfig();
  const { server, manager } = createApp({ config });

  const idleTimer = setInterval(() => {
    manager.tickIdle().catch((err) => {
      console.error("[firulais] idle tick error:", err);
    });
  }, 15_000);
  idleTimer.unref();

  server.listen(config.port, "0.0.0.0", () => {
    console.log(
      `[firulais] listening on :${config.port} (auth=${config.authMode}, maxRam=${config.maxRamMb}MB, idleSleep=${config.idleSleepSec}s)`
    );
  });

  const handleSignal = async (sig) => {
    console.log(`[firulais] received ${sig}, shutting down cleanly...`);
    clearInterval(idleTimer);
    server.close();
    await manager.shutdown();
    process.exit(0);
  };

  process.on("SIGTERM", () => handleSignal("SIGTERM"));
  process.on("SIGINT", () => handleSignal("SIGINT"));
}
