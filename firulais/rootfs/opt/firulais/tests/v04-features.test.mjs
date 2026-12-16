import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createAuthenticator } from "../src/auth.mjs";
import { createBrowserManager } from "../src/browser-manager.mjs";
import { loadConfig } from "../src/config.mjs";
import { createApp } from "../src/server.mjs";

describe("Firulais v0.4.0 features (Downloads, Upload, Shadow DOM / CDP AXTree, Standalone UI)", () => {
  it("captures downloads, serves JSON & raw binary, uploads files, resolves Shadow DOM handles, and gates Standalone UI", async () => {
    const tmpDownloads = await fs.mkdtemp(path.join(os.tmpdir(), "firulais-dl-test-"));
    const pageEvents = new EventEmitter();
    const shadowClicks = [];
    const uploadedPayloads = [];

    const shadowElementHandle = {
      click: vi.fn(async () => {
        shadowClicks.push("shadow-e1");
      }),
      fill: vi.fn(async () => {}),
      selectOption: vi.fn(async () => {}),
      setInputFiles: vi.fn(async (payload) => {
        uploadedPayloads.push(payload);
      }),
    };

    const fakePage = {
      url: () => "https://portal.example.com/invoices",
      title: async () => "Invoices",
      on: (ev, fn) => pageEvents.on(ev, fn),
      isClosed: () => false,
      goto: vi.fn(async () => {}),
      evaluate: vi.fn(async (fn, arg) => {
        if (typeof arg === "string" && /^e\d+$/.test(arg)) return { status: "ok" };
        if (typeof arg === "number") return true;
        return {
          nodes: [
            {
              ref: "e1",
              role: "button",
              name: "Descargar Factura",
              tagName: "button",
              isPassword: false,
              isDisabled: false,
              inShadowDom: true,
              value: "",
              bbox: { x: 20, y: 20, width: 140, height: 36 },
            },
            {
              ref: "e2",
              role: "file_input",
              name: "Adjuntar comprobante",
              tagName: "input",
              inputType: "file",
              isPassword: false,
              isDisabled: false,
              inShadowDom: true,
              value: "",
              bbox: { x: 0, y: 0, width: 0, height: 0 },
            },
          ],
          nextCounter: 3,
        };
      }),
      evaluateHandle: vi.fn(async () => ({
        asElement: () => shadowElementHandle,
        dispose: vi.fn(async () => {}),
      })),
      locator: () => ({
        first: () => ({
          click: vi.fn(async () => {}),
          fill: vi.fn(async () => {}),
          selectOption: vi.fn(async () => {}),
          setInputFiles: vi.fn(async (payload) => {
            uploadedPayloads.push(payload);
          }),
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
      readCgroupRamMb: async () => 300,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      chromium: {
        launchPersistentContext: async () => ({
          addInitScript: vi.fn(async () => {}),
          route: vi.fn(async () => {}),
          pages: () => [fakePage],
          newPage: async () => fakePage,
          request: {
            get: vi.fn(async () => ({
              ok: () => true,
              body: async () => Buffer.from("%PDF-1.4 REAL FETCHED RECEIPT"),
            })),
          },
          storageState: vi.fn(async () => {}),
          close: vi.fn(async () => {}),
        }),
      },
    };

    const config = loadConfig({
      AUTH_MODE: "bearer_token",
      BEARER_TOKEN: "test-firulais-bearer-secret-9999",
      DOWNLOADS_DIR: tmpDownloads,
      ENABLE_STANDALONE_UI: "true",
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

      // Standalone UI served when ENABLE_STANDALONE_UI=true
      const uiRes = await fetch(`${base}/`);
      expect(uiRes.status).toBe(200);
      expect(await uiRes.text()).toContain("Firulais Browser");

      const created = await (await fetch(`${base}/v1/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({ mode: "ephemeral" }),
      })).json();
      const sid = created.value.sessionId;

      // Snapshot marks Shadow DOM elements and exposes file_input
      const snap = await (await fetch(`${base}/v1/sessions/${sid}/snapshot`, { headers })).json();
      expect(snap.value.treeText).toContain('(shadow)');
      expect(snap.value.refs.e1.inShadowDom).toBe(true);
      expect(snap.value.refs.e2.role).toBe("file_input");

      // Clicking Shadow DOM button uses evaluateHandle -> ElementHandle
      const clickRes = await fetch(`${base}/v1/sessions/${sid}/act`, {
        method: "POST",
        headers,
        body: JSON.stringify({ kind: "click", ref: "e1" }),
      });
      expect(clickRes.status).toBe(200);
      expect(shadowClicks).toEqual(["shadow-e1"]);

      // Simulate browser download event -> saved, listed, fetchable as JSON base64 AND ?raw=1 binary
      pageEvents.emit("download", {
        suggestedFilename: () => "../../factura-ute-2026.pdf",
        url: () => "https://portal.example.com/files/factura.pdf",
        saveAs: async (dest) => {
          await fs.writeFile(dest, Buffer.from("%PDF-1.4 FAKE INVOICE"));
        },
      });
      await new Promise((r) => setTimeout(r, 40));

      const dlList = await (await fetch(`${base}/v1/sessions/${sid}/downloads`, { headers })).json();
      expect(dlList.ok).toBe(true);
      expect(dlList.value.downloads).toHaveLength(1);
      expect(dlList.value.downloads[0].filename).toBe("factura-ute-2026.pdf");
      expect(dlList.value.downloads[0].mimeType).toBe("application/pdf");

      const dlId = dlList.value.downloads[0].downloadId;
      const dlJson = await (await fetch(`${base}/v1/sessions/${sid}/downloads/${dlId}`, { headers })).json();
      expect(Buffer.from(dlJson.value.base64Data, "base64").toString("utf8")).toBe("%PDF-1.4 FAKE INVOICE");

      const dlRaw = await fetch(`${base}/v1/sessions/${sid}/downloads/${dlId}?raw=1`, { headers });
      expect(dlRaw.status).toBe(200);
      expect(dlRaw.headers.get("content-type")).toBe("application/pdf");
      expect(await dlRaw.text()).toBe("%PDF-1.4 FAKE INVOICE");

      // Simulate inline PDF response where Chromium's PDF viewer replaces body() with HTML wrapper;
      // Firulais must fall back to context.request.get() with session cookies and capture %PDF bytes.
      pageEvents.emit("response", {
        status: () => 200,
        url: () => "https://portal.example.com/genteag/aopenpdf.aspx?token=abc",
        headers: () => ({
          "content-type": "application/pdf",
          "content-disposition": "inline; filename=recibo-nov.pdf",
        }),
        body: async () => Buffer.from("<!doctype html><html><body>PDF viewer wrapper</body></html>"),
      });
      await new Promise((r) => setTimeout(r, 40));
      const dlList2 = await (await fetch(`${base}/v1/sessions/${sid}/downloads`, { headers })).json();
      expect(dlList2.value.downloads).toHaveLength(2);
      expect(dlList2.value.downloads[1].filename).toBe("recibo-nov.pdf");
      const dl2Full = await (
        await fetch(`${base}/v1/sessions/${sid}/downloads/${dlList2.value.downloads[1].downloadId}`, { headers })
      ).json();
      expect(Buffer.from(dl2Full.value.base64Data, "base64").toString("utf8")).toBe(
        "%PDF-1.4 REAL FETCHED RECEIPT"
      );

      // Upload file into Shadow DOM file_input via POST /upload
      const upRes = await (await fetch(`${base}/v1/sessions/${sid}/upload`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ref: "e2",
          filename: "comprobante.pdf",
          mimeType: "application/pdf",
          base64Data: Buffer.from("RECEIPT-DATA").toString("base64"),
        }),
      })).json();
      expect(upRes.ok).toBe(true);
      expect(upRes.value.filename).toBe("comprobante.pdf");
      expect(uploadedPayloads).toHaveLength(1);
      expect(uploadedPayloads[0].buffer.toString("utf8")).toBe("RECEIPT-DATA");

      // Closing session wipes per-session downloads directory
      await fetch(`${base}/v1/sessions/${sid}`, { method: "DELETE", headers });
      await expect(fs.access(path.join(tmpDownloads, sid))).rejects.toThrow();
    } finally {
      await manager.shutdown();
      await new Promise((resolve) => server.close(resolve));
      await fs.rm(tmpDownloads, { recursive: true, force: true }).catch(() => {});
    }
  });
});
