import { createHash, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

function sha256Buffer(value) {
  return createHash("sha256").update(value, "utf8").digest();
}

function constantTimeTokenMatch(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string") return false;
  if (!provided || !expected) return false;
  const a = sha256Buffer(provided);
  const b = sha256Buffer(expected);
  return timingSafeEqual(a, b) && provided.length === expected.length;
}

function getHeader(headers, name) {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      return Array.isArray(value) ? value[0] : value;
    }
  }
  return undefined;
}

/**
 * Dual-mode authenticator supporting Cloudflare Access RS256 JWTs and Bearer tokens.
 * Never falls back across modes.
 */
export function createAuthenticator(config, deps = {}) {
  const jwks =
    config.authMode === "cloudflare_access"
      ? (deps.jwks ?? createRemoteJWKSet(new URL("/cdn-cgi/access/certs", `${config.cfTeamDomain}/`)))
      : null;

  const allowedIssuers =
    config.authMode === "cloudflare_access" && config.cfTeamDomain
      ? [config.cfTeamDomain, `${config.cfTeamDomain}/`]
      : [];

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {URL} urlObj
   * @param {{ isWs?: boolean }} [opts]
   */
  async function authenticate(req, urlObj, { isWs = false } = {}) {
    if (config.authMode === "bearer_token") {
      const authHeader = getHeader(req.headers, "authorization");
      let token;
      if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
        token = authHeader.slice(7).trim();
      } else if (isWs && urlObj?.searchParams?.get("token")) {
        token = urlObj.searchParams.get("token")?.trim();
      }

      if (!token) {
        return {
          ok: false,
          status: 401,
          code: "UNAUTHORIZED",
          message: "Missing bearer token",
        };
      }

      if (!constantTimeTokenMatch(token, config.bearerToken)) {
        return {
          ok: false,
          status: 403,
          code: "FORBIDDEN",
          message: "Invalid bearer token",
        };
      }

      return { ok: true, subject: "bearer-client" };
    }

    // cloudflare_access mode
    const assertion = getHeader(req.headers, "cf-access-jwt-assertion")?.trim();
    if (!assertion) {
      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Missing Cf-Access-Jwt-Assertion header",
      };
    }

    try {
      const { payload } = await jwtVerify(assertion, jwks, {
        algorithms: ["RS256"],
        issuer: allowedIssuers,
        audience: config.cfAud,
      });

      const subject =
        typeof payload.email === "string"
          ? payload.email
          : typeof payload.common_name === "string"
            ? payload.common_name
            : typeof payload.sub === "string"
              ? payload.sub
              : "cf-access-service";

      return { ok: true, subject };
    } catch (err) {
      const code = err?.code || "";
      const claim = err?.claim || "";
      if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED" && (claim === "aud" || claim === "iss")) {
        return {
          ok: false,
          status: 403,
          code: "FORBIDDEN",
          message: `Cloudflare Access JWT rejected (${claim} mismatch)`,
        };
      }

      return {
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
        message: "Invalid or expired Cloudflare Access JWT",
      };
    }
  }

  return { authenticate };
}
