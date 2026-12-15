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
 * Captures a compact, token-efficient Accessibility snapshot with ephemeral [eN] DOM markers.
 * @param {import('playwright').Page} page
 * @param {{ maxNodes?: number }} [opts]
 */
export async function captureAccessibleSnapshot(page, { maxNodes = 250 } = {}) {
  const rawUrl = page.url();
  const safeUrl = scrubSensitiveText(rawUrl);
  const rawTitle = await page.title();
  const safeTitle = scrubSensitiveText(rawTitle);

  const rawNodes = await page.evaluate((limit) => {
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

    // Clean stale markers first
    document.querySelectorAll("[data-firulais-ref]").forEach((el) => {
      el.removeAttribute("data-firulais-ref");
    });

    const elements = Array.from(document.querySelectorAll(INTERACTIVE_SELECTOR));
    const results = [];
    let counter = 1;

    for (const el of elements) {
      if (results.length >= limit) break;
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) {
        continue;
      }

      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;

      const tagName = el.tagName.toLowerCase();
      const inputType = tagName === "input" ? (el.getAttribute("type") || "text").toLowerCase() : undefined;
      if (inputType === "hidden") continue;

      const isPassword =
        inputType === "password" ||
        (el.getAttribute("autocomplete") || "").toLowerCase().includes("one-time-code");

      const ref = `e${counter++}`;
      el.setAttribute("data-firulais-ref", ref);

      const explicitRole = el.getAttribute("role");
      const role =
        explicitRole ||
        (tagName === "a"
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
      const labelText =
        el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`)
          ? (document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent || "").trim()
          : "";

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
        value: isPassword ? "[REDACTED]" : rawValue,
        bbox: {
          x: Math.round(rect.x),
          y: Math.round(rect.y),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        },
      });
    }

    return results;
  }, maxNodes);

  const refs = {};
  const lines = [];

  for (const node of rawNodes) {
    const cleanName = scrubSensitiveText(node.name);
    const cleanValue = node.isPassword ? "[REDACTED]" : scrubSensitiveText(node.value);
    const domDigest = computeDomDigest({
      url: safeUrl,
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
      bbox: node.bbox,
      domDigest,
    };

    const valueSuffix = cleanValue && node.role === "textbox" ? ` val="${cleanValue.slice(0, 40)}"` : "";
    lines.push(`- ${node.role} "${cleanName}" [${node.ref}]${valueSuffix}`);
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
