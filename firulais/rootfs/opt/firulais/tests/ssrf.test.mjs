import { describe, expect, it } from "vitest";
import { isPrivateIp, validateNavigationUrl } from "../src/ssrf.mjs";

describe("isPrivateIp", () => {
  it("blocks private IPv4 ranges including HAOS Supervisor and metadata", () => {
    const blocked = [
      "0.0.0.0",
      "10.0.0.1",
      "100.64.0.1",
      "127.0.0.1",
      "127.255.255.254",
      "169.254.169.254",
      "172.16.0.1",
      "172.30.32.2", // HAOS Supervisor internal network
      "192.168.1.50",
      "224.0.0.1",
    ];
    for (const ip of blocked) {
      expect(isPrivateIp(ip), `expected ${ip} to be private`).toBe(true);
    }
  });

  it("blocks private IPv6 and IPv4-mapped IPv6 addresses", () => {
    const blocked = [
      "::1",
      "::",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:192.168.1.10",
      "::ffff:c0a8:10a",
      "::ffff:172.30.32.2",
    ];
    for (const ip of blocked) {
      expect(isPrivateIp(ip), `expected ${ip} to be private`).toBe(true);
    }
  });

  it("allows genuinely public IPv4 and IPv6 addresses", () => {
    expect(isPrivateIp("1.1.1.1")).toBe(false);
    expect(isPrivateIp("8.8.8.8")).toBe(false);
    expect(isPrivateIp("93.184.216.34")).toBe(false);
    expect(isPrivateIp("2606:4700:4700::1111")).toBe(false);
  });
});

describe("validateNavigationUrl", () => {
  it("rejects non-http(s) schemes", async () => {
    for (const bad of ["file:///etc/passwd", "javascript:alert(1)", "chrome://settings", "data:text/html,hi"]) {
      const res = await validateNavigationUrl(bad);
      expect(res.ok).toBe(false);
      expect(res.code).toBe("SSRF_BLOCKED");
    }
  });

  it("rejects internal hostnames and suffixes without touching DNS", async () => {
    let dnsCalled = false;
    const lookupFn = async () => {
      dnsCalled = true;
      return [{ address: "1.1.1.1", family: 4 }];
    };

    for (const bad of [
      "http://localhost:8123",
      "http://homeassistant:8123",
      "http://hassio/supervisor",
      "http://adguard.local/login",
      "http://router.lan",
      "http://printer.home.arpa",
      "http://intranet",
    ]) {
      const res = await validateNavigationUrl(bad, { lookupFn });
      expect(res.ok).toBe(false);
      expect(res.code).toBe("SSRF_BLOCKED");
    }
    expect(dnsCalled).toBe(false);
  });

  it("blocks DNS rebinding / multi-record DNS resolving to any private IP", async () => {
    const lookupFn = async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "172.30.32.2", family: 4 },
    ];
    const res = await validateNavigationUrl("https://evil-rebind.example.com", { lookupFn });
    expect(res.ok).toBe(false);
    expect(res.code).toBe("SSRF_BLOCKED");
    expect(res.reason).toContain("172.30.32.2");
  });

  it("allows public URLs when all resolved records are public", async () => {
    const lookupFn = async () => [{ address: "93.184.216.34", family: 4 }];
    const res = await validateNavigationUrl("https://example.com/path", { lookupFn });
    expect(res.ok).toBe(true);
    expect(res.ips).toEqual(["93.184.216.34"]);
  });
});
