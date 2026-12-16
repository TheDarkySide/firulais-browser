import { scrubSensitiveText } from "./a11y.mjs";

const INVISIBLE_BIDI_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const BEARER_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi;
const API_KEY_REGEX = /\b(?:sk|ghp|gho|AIza|EAA)[A-Za-z0-9_-]{16,}\b/g;

/**
 * SEC-1 scrubber that preserves Markdown line breaks and structure.
 * @param {string} md
 */
export function scrubMarkdown(md) {
  if (typeof md !== "string") return "";
  return md
    .replace(INVISIBLE_BIDI_REGEX, "")
    .replace(JWT_REGEX, "[REDACTED:JWT]")
    .replace(BEARER_REGEX, "Bearer [REDACTED:TOKEN]")
    .replace(API_KEY_REGEX, "[REDACTED:KEY]")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/**
 * Extracts clean Reader-Mode Markdown from the active page's primary content area,
 * pruning navigation chrome, scripts, styles, ads, and cookie banners.
 * @param {import('playwright').Page} page
 * @param {{ maxChars?: number }} [opts]
 */
export async function extractPageMarkdown(page, { maxChars = 12_000 } = {}) {
  const safeUrl = scrubSensitiveText(typeof page.url === "function" ? page.url() : "");
  const safeTitle = scrubSensitiveText(typeof page.title === "function" ? await page.title() : "");

  let rawMarkdown = "";
  if (typeof page.evaluate === "function") {
    try {
      const extracted = await page.evaluate(() => {
        const REMOVE_SELECTORS = [
          "script",
          "style",
          "noscript",
          "svg",
          "canvas",
          "iframe",
          "template",
          "nav",
          "footer",
          "aside",
          "[role='navigation']",
          "[role='banner']",
          "[role='contentinfo']",
          "[aria-hidden='true']",
        ].join(",");

        const candidate =
          document.querySelector("article") ||
          document.querySelector("main") ||
          document.querySelector("[role='main']") ||
          document.body;

        if (!candidate) return "";
        const clone = candidate.cloneNode(true);
        clone.querySelectorAll(REMOVE_SELECTORS).forEach((el) => el.remove());

        const parts = [];
        const walk = (node) => {
          if (!node) return;
          if (node.nodeType === Node.TEXT_NODE) {
            const t = (node.nodeValue || "").replace(/\s+/g, " ");
            if (t.trim()) parts.push(t);
            return;
          }
          if (node.nodeType !== Node.ELEMENT_NODE) return;

          const tag = node.tagName.toLowerCase();
          if (tag === "br") {
            parts.push("\n");
            return;
          }
          if (tag === "hr") {
            parts.push("\n---\n");
            return;
          }
          if (/^h[1-6]$/.test(tag)) {
            const level = Number(tag[1]);
            const heading = (node.innerText || node.textContent || "").replace(/\s+/g, " ").trim();
            if (heading) parts.push(`\n\n${"#".repeat(level)} ${heading}\n\n`);
            return;
          }
          if (tag === "pre") {
            const code = (node.innerText || node.textContent || "").trim();
            if (code) parts.push(`\n\n\`\`\`\n${code}\n\`\`\`\n\n`);
            return;
          }
          if (tag === "code") {
            const code = (node.textContent || "").trim();
            if (code) parts.push(`\`${code}\``);
            return;
          }
          if (tag === "a") {
            const text = (node.innerText || node.textContent || "").replace(/\s+/g, " ").trim();
            const href = node.getAttribute("href") || "";
            if (text && href && /^https?:\/\//i.test(href)) {
              parts.push(`[${text}](${href})`);
            } else if (text) {
              parts.push(text);
            }
            return;
          }
          if (tag === "li") {
            const item = (node.innerText || node.textContent || "").replace(/\s+/g, " ").trim();
            if (item) parts.push(`\n- ${item}`);
            return;
          }
          if (tag === "blockquote") {
            const quote = (node.innerText || node.textContent || "").replace(/\s+/g, " ").trim();
            if (quote) parts.push(`\n\n> ${quote}\n\n`);
            return;
          }
          if (tag === "tr") {
            const cells = Array.from(node.querySelectorAll("th,td")).map((c) =>
              (c.innerText || c.textContent || "").replace(/\s+/g, " ").trim()
            );
            if (cells.some(Boolean)) {
              parts.push(`\n| ${cells.join(" | ")} |`);
            }
            return;
          }

          const isBlock = /^(p|div|section|article|header|ul|ol|table|figure|figcaption)$/.test(tag);
          if (isBlock) parts.push("\n");
          for (const child of node.childNodes) {
            walk(child);
          }
          if (isBlock) parts.push("\n");
        };

        walk(clone);
        return parts.join("");
      });
      if (typeof extracted === "string") {
        rawMarkdown = extracted;
      }
    } catch {
      rawMarkdown = "";
    }
  }

  const scrubbed = scrubMarkdown(rawMarkdown);
  const clampedLimit = Math.max(500, Math.min(30_000, Number(maxChars) || 12_000));
  const truncated = scrubbed.length > clampedLimit;
  const markdown = truncated ? `${scrubbed.slice(0, clampedLimit)}\n\n[...truncated]` : scrubbed;
  const wordCount = markdown ? markdown.split(/\s+/).filter(Boolean).length : 0;

  return {
    url: safeUrl,
    title: safeTitle,
    markdown,
    wordCount,
    truncated,
    extractedAtIso: new Date().toISOString(),
  };
}
