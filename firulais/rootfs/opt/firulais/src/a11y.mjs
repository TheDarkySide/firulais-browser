import { createHash } from "node:crypto";

const INVISIBLE_BIDI_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const BEARER_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi;
const API_KEY_REGEX = /\b(?:sk|ghp|gho|AIza|EAA)[A-Za-z0-9_-]{16,}\b/g;

/**
 * SEC-1 text scrubber: strips invisible/bidi prompt-injection chars and redacts common secret patterns.
 * @param {string} text
 */
export function scrubSensitiveText(text) {
  if (typeof text !== "string") return "";
  return text
    .replace(INVISIBLE_BIDI_REGEX, "")
    .replace(JWT_REGEX, "[REDACTED:JWT]")
    .replace(BEARER_REGEX, "Bearer [REDACTED:TOKEN]")
    .replace(API_KEY_REGEX, "[REDACTED:KEY]")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Computes a deterministic 32-char SHA-256 digest for anti-drift HITL verification.
 */
export function computeDomDigest({ url, ref, role, name, value = "" }) {
  return createHash("sha256")
    .update(`${url}|${ref}|${role}|${name}|${value}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

/**
 * Extracts interactive visible elements inside a single Playwright Frame, assigning ephemeral
 * `data-firulais-ref="eN"` attributes starting from `startCounter`.
 */
async function extractFrameNodes(frame, { startCounter, maxNodes, frameOffsetX = 0, frameOffsetY = 0 }) {
  return frame.evaluate(
    ({ start, limit, offsetX, offsetY }) => {
      const INTERACTIVE_SELECTOR = [
        "a[href]",
        "button",
        "input",
        "textarea",
        "select",
        "[role='button']",
        "[role='link']",
        "[role='textbox']",
        "[role='checkbox']",
        "[role='radio']",
        "[role='switch']",
        "[role='combobox']",
        "[role='tab']",
        "[role='menuitem']",
        "[contenteditable='true']",
      ].join(",");

      document.querySelectorAll("[data-firulais-ref]").forEach((el) => {
        el.removeAttribute("data-firulais-ref");
      });
      window.__firulaisRefs = Object.create(null);

      // Recursively collect interactive elements across Light DOM + open Shadow DOM trees
      // (Home Assistant Lit, Salesforce LWC, SAP Fiori, Material Web, Shoelace, etc.)
      const seen = new Set();
      const collected = [];
      const walkRoot = (root, inShadow, depth) => {
        if (!root || depth > 8 || collected.length >= limit * 3) return;
        const matches = root.querySelectorAll ? root.querySelectorAll(INTERACTIVE_SELECTOR) : [];
        for (const el of matches) {
          if (!seen.has(el)) {
            seen.add(el);
            collected.push({ el, inShadow });
          }
        }
        const allNodes = root.querySelectorAll ? root.querySelectorAll("*") : [];
        for (const host of allNodes) {
          if (host.shadowRoot) {
            walkRoot(host.shadowRoot, true, depth + 1);
          }
        }
      };
      walkRoot(document, false, 0);

      const results = [];
      let counter = start;

      for (const { el, inShadow } of collected) {
        if (results.length >= limit) break;
        const tagName = el.tagName.toLowerCase();
        const inputType = tagName === "input" ? (el.getAttribute("type") || "text").toLowerCase() : undefined;
        if (inputType === "hidden") continue;

        const style = window.getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        // File inputs are frequently styled visually hidden (0x0 / opacity:0) behind a custom Upload button;
        // still expose them so agents can attach files cleanly via POST /upload.
        const isFileInput = tagName === "input" && inputType === "file";
        if (!isFileInput) {
          if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) {
            continue;
          }
          if (rect.width <= 0 || rect.height <= 0) continue;
        }

        const isPassword =
          inputType === "password" ||
          (el.getAttribute("autocomplete") || "").toLowerCase().includes("one-time-code");
        const isDisabled =
          Boolean(el.disabled) ||
          (el.getAttribute("aria-disabled") || "").toLowerCase() === "true";

        const ref = `e${counter++}`;
        window.__firulaisRefs[ref] = el;
        if (!inShadow) {
          el.setAttribute("data-firulais-ref", ref);
        }

        const explicitRole = el.getAttribute("role");
        const role =
          explicitRole ||
          (isFileInput
            ? "file_input"
            : tagName === "a"
              ? "link"
              : tagName === "button"
                ? "button"
                : tagName === "textarea"
                  ? "textbox"
                  : tagName === "select"
                    ? "combobox"
                    : inputType === "checkbox"
                      ? "checkbox"
                      : inputType === "radio"
                        ? "radio"
                        : inputType === "submit" || inputType === "button"
                          ? "button"
                          : "textbox");

        const ariaLabel = el.getAttribute("aria-label") || "";
        const placeholder = el.getAttribute("placeholder") || "";
        const innerText = (el.innerText || el.textContent || "").trim().slice(0, 120);
        const rootNode = typeof el.getRootNode === "function" ? el.getRootNode() : document;
        const labelEl =
          el.id && rootNode?.querySelector ? rootNode.querySelector(`label[for="${CSS.escape(el.id)}"]`) : null;
        const labelText = labelEl ? (labelEl.textContent || "").trim() : "";

        const name = (ariaLabel || labelText || innerText || placeholder || el.getAttribute("name") || "").slice(0, 120);
        const rawValue =
          tagName === "input" || tagName === "textarea" || tagName === "select"
            ? String(el.value ?? "").slice(0, 120)
            : "";

        results.push({
          ref,
          role,
          name,
          tagName,
          inputType,
          isPassword,
          isDisabled,
          inShadowDom: inShadow,
          value: isPassword ? "[REDACTED]" : rawValue,
          bbox: {
            x: Math.round(rect.x + offsetX),
            y: Math.round(rect.y + offsetY),
            width: Math.round(rect.width),
            height: Math.round(rect.height),
          },
        });
      }

      return { nodes: results, nextCounter: counter };
    },
    { start: startCounter, limit: maxNodes, offsetX: frameOffsetX, offsetY: frameOffsetY }
  );
}

/**
 * Captures a compact, token-efficient Accessibility snapshot across the main frame AND
 * visible child iframes (including cross-origin OOPIFs via Playwright CDP), assigning
 * ephemeral [eN] DOM markers and accurate viewport-relative bounding boxes.
 * @param {import('playwright').Page} page
 * @param {{ maxNodes?: number }} [opts]
 */
export async function captureAccessibleSnapshot(page, { maxNodes = 250 } = {}) {
  const rawUrl = page.url();
  const safeUrl = scrubSensitiveText(rawUrl);
  const rawTitle = await page.title();
  const safeTitle = scrubSensitiveText(rawTitle);

  const refs = {};
  const lines = [];
  let nextCounter = 1;
  let remaining = maxNodes;

  // Support mock pages in unit tests (where page.frames is not defined) and real Playwright pages
  const frames = typeof page.frames === "function" ? page.frames() : [page];

  for (let frameIndex = 0; frameIndex < frames.length && remaining > 0; frameIndex++) {
    const frame = frames[frameIndex];
    const isChildFrame = frameIndex > 0;

    let offsetX = 0;
    let offsetY = 0;
    if (isChildFrame && typeof frame.frameElement === "function") {
      try {
        const elHandle = await frame.frameElement();
        const box = await elHandle?.boundingBox?.();
        if (!box || box.width <= 0 || box.height <= 0) {
          continue; // skip invisible/zero-size iframes (tracking pixels, etc.)
        }
        offsetX = box.x;
        offsetY = box.y;
      } catch {
        continue; // detached or inaccessible frame
      }
    }

    let extracted;
    try {
      const res = await extractFrameNodes(frame, {
        startCounter: nextCounter,
        maxNodes: remaining,
        frameOffsetX: offsetX,
        frameOffsetY: offsetY,
      });
      // Back-compat with simple unit test mocks returning an array directly
      if (Array.isArray(res)) {
        extracted = { nodes: res, nextCounter: nextCounter + res.length };
      } else {
        extracted = res;
      }
    } catch {
      continue; // skip frames mid-navigation or detached
    }

    nextCounter = extracted.nextCounter;
    remaining -= extracted.nodes.length;
    const frameUrl = typeof frame.url === "function" ? scrubSensitiveText(frame.url()) : safeUrl;

    if (isChildFrame && extracted.nodes.length > 0) {
      lines.push(`# iframe[${frameIndex}] (${frameUrl.slice(0, 80)})`);
    }

    for (const node of extracted.nodes) {
      const cleanName = scrubSensitiveText(node.name);
      const cleanValue = node.isPassword ? "[REDACTED]" : scrubSensitiveText(node.value);
      const domDigest = computeDomDigest({
        url: frameUrl || safeUrl,
        ref: node.ref,
        role: node.role,
        name: cleanName,
        value: cleanValue,
      });

      refs[node.ref] = {
        ref: node.ref,
        role: node.role,
        name: cleanName,
        tagName: node.tagName,
        ...(node.inputType ? { inputType: node.inputType } : {}),
        isPassword: Boolean(node.isPassword),
        isDisabled: Boolean(node.isDisabled),
        ...(node.inShadowDom ? { inShadowDom: true } : {}),
        bbox: node.bbox,
        domDigest,
        frameIndex,
        frameUrl,
      };

      const valueSuffix = cleanValue && node.role === "textbox" ? ` val="${cleanValue.slice(0, 40)}"` : "";
      const disabledSuffix = node.isDisabled ? " (disabled)" : "";
      const shadowSuffix = node.inShadowDom ? " (shadow)" : "";
      const indent = isChildFrame ? "  " : "";
      lines.push(
        `${indent}- ${node.role} "${cleanName}" [${node.ref}]${valueSuffix}${disabledSuffix}${shadowSuffix}`
      );
    }
  }

  // Fallback for closed Shadow DOM / custom canvas accessibility trees via native CDP AXTree
  if (Object.keys(refs).length === 0 && typeof page.context === "function") {
    try {
      const ctx = page.context();
      if (typeof ctx?.newCDPSession === "function") {
        const cdp = await ctx.newCDPSession(page);
        try {
          const axRes = await cdp.send("Accessibility.getFullAXTree");
          const INTERACTIVE_ROLES = new Set([
            "button",
            "link",
            "textbox",
            "searchbox",
            "checkbox",
            "radio",
            "switch",
            "combobox",
            "tab",
            "menuitem",
          ]);
          for (const axNode of axRes?.nodes || []) {
            if (Object.keys(refs).length >= maxNodes) break;
            if (axNode.ignored) continue;
            const role = String(axNode.role?.value || "").toLowerCase();
            if (!INTERACTIVE_ROLES.has(role)) continue;
            const cleanName = scrubSensitiveText(String(axNode.name?.value || "")).slice(0, 120);
            if (!cleanName) continue;
            const isDisabled = Boolean(
              (axNode.properties || []).find((p) => p.name === "disabled" && p.value?.value === true)
            );
            const ref = `e${nextCounter++}`;
            const domDigest = computeDomDigest({ url: safeUrl, ref, role, name: cleanName, value: "" });
            refs[ref] = {
              ref,
              role,
              name: cleanName,
              tagName: role,
              isPassword: false,
              isDisabled,
              inShadowDom: true,
              backendDOMNodeId: axNode.backendDOMNodeId ?? null,
              bbox: null,
              domDigest,
              frameIndex: 0,
              frameUrl: safeUrl,
            };
            lines.push(`- ${role} "${cleanName}" [${ref}]${isDisabled ? " (disabled)" : ""} (ax)`);
          }
        } finally {
          await cdp.detach?.().catch(() => {});
        }
      }
    } catch {
      // ignore if CDP AXTree unavailable
    }
  }

  const pageDigest = createHash("sha256")
    .update(`${safeUrl}\n${safeTitle}\n${lines.join("\n")}`, "utf8")
    .digest("hex")
    .slice(0, 32);

  return {
    url: safeUrl,
    title: safeTitle,
    treeText: lines.join("\n"),
    refs,
    pageDigest,
    capturedAtIso: new Date().toISOString(),
  };
}

/**
 * Captures a compact JPEG screenshot with password fields blurred and optional red [eN] bounding boxes.
 * @param {import('playwright').Page} page
 * @param {{ highlightRefs?: string[], refs?: Record<string, any>, quality?: number }} [opts]
 */
export async function captureAnnotatedScreenshot(
  page,
  { highlightRefs = [], refs = {}, quality = 75 } = {}
) {
  const validHighlights = highlightRefs.filter((r) => refs[r]?.bbox);
  const boxes = validHighlights.map((ref) => ({ ref, ...refs[ref].bbox }));

  await page.evaluate((overlayBoxes) => {
    // Blur password/OTP fields before screenshot
    document
      .querySelectorAll('input[type="password"], input[autocomplete*="one-time-code"]')
      .forEach((el) => {
        el.dataset.firulaisOrigFilter = el.style.filter || "";
        el.style.filter = "blur(8px)";
      });

    if (overlayBoxes.length > 0) {
      const existing = document.getElementById("__firulais_hitl_overlay");
      if (existing) existing.remove();

      const ns = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(ns, "svg");
      svg.id = "__firulais_hitl_overlay";
      svg.setAttribute("style", "position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:2147483647;");

      for (const box of overlayBoxes) {
        const rect = document.createElementNS(ns, "rect");
        rect.setAttribute("x", String(Math.max(0, box.x - 2)));
        rect.setAttribute("y", String(Math.max(0, box.y - 2)));
        rect.setAttribute("width", String(box.width + 4));
        rect.setAttribute("height", String(box.height + 4));
        rect.setAttribute("fill", "rgba(239, 68, 68, 0.14)");
        rect.setAttribute("stroke", "#ef4444");
        rect.setAttribute("stroke-width", "3");
        rect.setAttribute("rx", "4");
        svg.appendChild(rect);

        const labelBg = document.createElementNS(ns, "rect");
        const ly = Math.max(0, box.y - 22);
        labelBg.setAttribute("x", String(Math.max(0, box.x - 2)));
        labelBg.setAttribute("y", String(ly));
        labelBg.setAttribute("width", String(Math.max(36, box.ref.length * 9 + 14)));
        labelBg.setAttribute("height", "20");
        labelBg.setAttribute("fill", "#ef4444");
        labelBg.setAttribute("rx", "4");
        svg.appendChild(labelBg);

        const text = document.createElementNS(ns, "text");
        text.setAttribute("x", String(Math.max(4, box.x + 4)));
        text.setAttribute("y", String(ly + 14));
        text.setAttribute("fill", "#ffffff");
        text.setAttribute("font-family", "monospace");
        text.setAttribute("font-size", "12");
        text.setAttribute("font-weight", "bold");
        text.textContent = `[${box.ref}]`;
        svg.appendChild(text);
      }

      document.documentElement.appendChild(svg);
    }
  }, boxes);

  try {
    const buffer = await page.screenshot({ type: "jpeg", quality });
    return {
      mimeType: "image/jpeg",
      base64Data: buffer.toString("base64"),
      highlightedRefs: validHighlights,
    };
  } finally {
    await page
      .evaluate(() => {
        document.getElementById("__firulais_hitl_overlay")?.remove();
        document
          .querySelectorAll("[data-firulais-orig-filter]")
          .forEach((el) => {
            el.style.filter = el.dataset.firulaisOrigFilter || "";
            delete el.dataset.firulaisOrigFilter;
          });
      })
      .catch(() => {});
  }
}
