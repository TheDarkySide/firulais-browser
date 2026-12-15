import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "homeassistant",
  "hassio",
  "supervisor",
  "adguard",
  "metadata.google.internal",
  "metadata",
]);

const BLOCKED_SUFFIXES = [".local", ".lan", ".internal", ".home.arpa", ".localhost", ".localdomain"];

export const CHROMIUM_ANTI_SSRF_ARGS = Object.freeze([
  "--host-resolver-rules=MAP localhost ~NOTFOUND, MAP *.local ~NOTFOUND, MAP *.lan ~NOTFOUND, MAP *.internal ~NOTFOUND, MAP *.home.arpa ~NOTFOUND, MAP homeassistant ~NOTFOUND, MAP hassio ~NOTFOUND, MAP supervisor ~NOTFOUND",
  "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
]);

function parseIpv4ToInt(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function ipv4InCidr(ipInt, baseStr, prefixLen) {
  const base = parseIpv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

function isPrivateIpv4(ip) {
  const ipInt = parseIpv4ToInt(ip);
  if (ipInt === null) return true;
  return (
    ipv4InCidr(ipInt, "0.0.0.0", 8) ||
    ipv4InCidr(ipInt, "10.0.0.0", 8) ||
    ipv4InCidr(ipInt, "100.64.0.0", 10) ||
    ipv4InCidr(ipInt, "127.0.0.0", 8) ||
    ipv4InCidr(ipInt, "169.254.0.0", 16) ||
    ipv4InCidr(ipInt, "172.16.0.0", 12) || // includes HAOS Supervisor 172.30.32.0/23
    ipv4InCidr(ipInt, "192.0.0.0", 24) ||
    ipv4InCidr(ipInt, "192.0.2.0", 24) ||
    ipv4InCidr(ipInt, "192.168.0.0", 16) ||
    ipv4InCidr(ipInt, "198.18.0.0", 15) ||
    ipv4InCidr(ipInt, "224.0.0.0", 4) ||
    ipv4InCidr(ipInt, "240.0.0.0", 4)
  );
}

function expandIpv6(raw) {
  let addr = raw.toLowerCase().trim();
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Handle embedded IPv4 suffix (e.g., ::ffff:127.0.0.1)
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4Part = addr.slice(lastColon + 1);
    const v4Int = parseIpv4ToInt(v4Part);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => "0"),
    ...right,
  ];
  if (groups.length !== 8) return null;

  const nums = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

/**
 * Returns true if the IP (IPv4, IPv6, or IPv4-mapped IPv6) belongs to a private,
 * loopback, link-local, CGNAT, multicast, or reserved network.
 * @param {string} rawIp
 */
export function isPrivateIp(rawIp) {
  if (typeof rawIp !== "string") return true;
  const ip = rawIp.trim().replace(/^\[|\]$/g, "");
  const version = net.isIP(ip);
  if (version === 4) {
    return isPrivateIpv4(ip);
  }
  if (version === 6) {
    const groups = expandIpv6(ip);
    if (!groups) return true;

    const allZero = groups.every((g) => g === 0);
    if (allZero) return true; // ::

    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true; // ::1

    // IPv4-mapped IPv6 ::ffff:0:0/96
    const isV4Mapped =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff;
    if (isV4Mapped) {
      const a = (groups[6] >>> 8) & 0xff;
      const b = groups[6] & 0xff;
      const c = (groups[7] >>> 8) & 0xff;
      const d = groups[7] & 0xff;
      return isPrivateIpv4(`${a}.${b}.${c}.${d}`);
    }

    // 6to4 (2002::/16) embedding an IPv4 address
    if (groups[0] === 0x2002) {
      const a = (groups[1] >>> 8) & 0xff;
      const b = groups[1] & 0xff;
      const c = (groups[2] >>> 8) & 0xff;
      const d = groups[2] & 0xff;
      if (isPrivateIpv4(`${a}.${b}.${c}.${d}`)) return true;
    }

    // fc00::/7 (Unique Local Address)
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-Local)
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 (Multicast)
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // 100::/64 (Discard-only)
    if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;

    return false;
  }
  return true;
}

/**
 * Validates that a target URL uses http/https and resolves strictly to public IPs.
 * @param {string} rawUrl
 * @param {{ lookupFn?: Function, allowPrivateNetwork?: boolean }} [opts]
 */
export async function validateNavigationUrl(
  rawUrl,
  { lookupFn = dns.lookup, allowPrivateNetwork = false } = {}
) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: String(rawUrl),
      reason: "Malformed URL",
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `Disallowed URL scheme: ${parsed.protocol}`,
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!hostname) {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: "Empty hostname",
    };
  }

  if (allowPrivateNetwork) {
    return { ok: true, url: parsed.toString(), hostname, ips: [] };
  }

  if (BLOCKED_HOSTNAMES.has(hostname)) {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `Blocked internal hostname: ${hostname}`,
    };
  }

  if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `Blocked internal domain suffix: ${hostname}`,
    };
  }

  const literalIpVersion = net.isIP(hostname);
  if (literalIpVersion !== 0) {
    if (isPrivateIp(hostname)) {
      return {
        ok: false,
        code: "SSRF_BLOCKED",
        target: rawUrl,
        reason: `Private or reserved IP literal: ${hostname}`,
      };
    }
    return { ok: true, url: parsed.toString(), hostname, ips: [hostname] };
  }

  if (!hostname.includes(".")) {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `Single-label internal hostname rejected: ${hostname}`,
    };
  }

  let records;
  try {
    records = await lookupFn(hostname, { all: true, verbatim: true });
  } catch {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `DNS resolution failed for ${hostname}`,
    };
  }

  const ips = (Array.isArray(records) ? records : [records])
    .map((r) => (typeof r === "string" ? r : r?.address))
    .filter(Boolean);

  if (ips.length === 0) {
    return {
      ok: false,
      code: "SSRF_BLOCKED",
      target: rawUrl,
      reason: `No DNS records returned for ${hostname}`,
    };
  }

  for (const ip of ips) {
    if (isPrivateIp(ip)) {
      return {
        ok: false,
        code: "SSRF_BLOCKED",
        target: rawUrl,
        reason: `Hostname ${hostname} resolved to private IP ${ip}`,
      };
    }
  }

  return { ok: true, url: parsed.toString(), hostname, ips };
}
