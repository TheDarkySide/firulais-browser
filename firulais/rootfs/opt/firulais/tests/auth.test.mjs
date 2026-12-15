import { describe, expect, it } from "vitest";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { createAuthenticator } from "../src/auth.mjs";
import { loadConfig } from "../src/config.mjs";

describe("createAuthenticator — bearer_token mode", () => {
  const config = loadConfig({
    AUTH_MODE: "bearer_token",
    BEARER_TOKEN: "super-secret-firulais-token-1234",
  });
  const auth = createAuthenticator(config);

  it("accepts matching Authorization Bearer header", async () => {
    const res = await auth.authenticate(
      { headers: { authorization: "Bearer super-secret-firulais-token-1234" } },
      new URL("http://localhost:8787/v1/health")
    );
    expect(res.ok).toBe(true);
  });

  it("accepts ?token= only for WebSocket upgrades", async () => {
    const httpRes = await auth.authenticate(
      { headers: {} },
      new URL("http://localhost:8787/v1/health?token=super-secret-firulais-token-1234"),
      { isWs: false }
    );
    expect(httpRes.ok).toBe(false);
    expect(httpRes.status).toBe(401);

    const wsRes = await auth.authenticate(
      { headers: {} },
      new URL("http://localhost:8787/ws/live?sid=s1&token=super-secret-firulais-token-1234"),
      { isWs: true }
    );
    expect(wsRes.ok).toBe(true);
  });

  it("rejects wrong token with 403", async () => {
    const res = await auth.authenticate(
      { headers: { authorization: "Bearer wrong-token" } },
      new URL("http://localhost:8787/v1/health")
    );
    expect(res.ok).toBe(false);
    expect(res.status).toBe(403);
  });
});

describe("createAuthenticator — cloudflare_access RS256 mode", () => {
  it("validates RS256 JWT, rejects wrong AUD with 403 and expired JWT with 401", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "cf-test-key";
    jwk.alg = "RS256";
    const jwks = createLocalJWKSet({ keys: [jwk] });

    const teamDomain = "https://lfnetwork.cloudflareaccess.com";
    const expectedAud = "95051a7e064aba8e7a119c1f094769af00076a60b19b50b2688a66bb1d0fc692";

    const config = loadConfig({
      AUTH_MODE: "cloudflare_access",
      CF_TEAM_DOMAIN: teamDomain,
      CF_AUD: expectedAud,
    });
    const auth = createAuthenticator(config, { jwks });

    // Valid JWT
    const validJwt = await new SignJWT({ common_name: "lf-hub-worker" })
      .setProtectedHeader({ alg: "RS256", kid: "cf-test-key" })
      .setIssuer(teamDomain)
      .setAudience(expectedAud)
      .setExpirationTime("5m")
      .sign(privateKey);

    const okRes = await auth.authenticate(
      { headers: { "cf-access-jwt-assertion": validJwt } },
      new URL("http://localhost:8787/v1/health")
    );
    expect(okRes.ok).toBe(true);
    expect(okRes.subject).toBe("lf-hub-worker");

    // Wrong audience -> 403 FORBIDDEN
    const wrongAudJwt = await new SignJWT({ email: "alexis@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "cf-test-key" })
      .setIssuer(teamDomain)
      .setAudience("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
      .setExpirationTime("5m")
      .sign(privateKey);

    const audRes = await auth.authenticate(
      { headers: { "cf-access-jwt-assertion": wrongAudJwt } },
      new URL("http://localhost:8787/v1/health")
    );
    expect(audRes.ok).toBe(false);
    expect(audRes.status).toBe(403);
    expect(audRes.code).toBe("FORBIDDEN");

    // Expired JWT -> 401 UNAUTHORIZED
    const expiredJwt = await new SignJWT({ email: "alexis@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "cf-test-key" })
      .setIssuer(teamDomain)
      .setAudience(expectedAud)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(privateKey);

    const expRes = await auth.authenticate(
      { headers: { "cf-access-jwt-assertion": expiredJwt } },
      new URL("http://localhost:8787/v1/health")
    );
    expect(expRes.ok).toBe(false);
    expect(expRes.status).toBe(401);
  });
});
