import os from "node:os";
import path from "node:path";
import { z } from "zod";

const BoolEnvSchema = z
  .union([z.boolean(), z.string()])
  .optional()
  .transform((val) => {
    if (typeof val === "boolean") return val;
    if (typeof val === "string") {
      return ["1", "true", "yes"].includes(val.trim().toLowerCase());
    }
    return false;
  });

const OptionalNonEmptyString = z
  .string()
  .optional()
  .transform((val) => {
    const trimmed = val?.trim();
    return trimmed ? trimmed : undefined;
  });

const RawConfigSchema = z
  .object({
    PORT: z.coerce.number().int().min(1).max(65535).default(8787),
    XVNC_HOST: z.string().min(1).default("127.0.0.1"),
    XVNC_PORT: z.coerce.number().int().min(1).max(65535).default(6900),
    PROFILES_DIR: z.string().min(1).default("/data/profiles"),
    DOWNLOADS_DIR: z
      .string()
      .min(1)
      .default(path.join(os.tmpdir(), "firulais-downloads")),
    AUTH_MODE: z.enum(["cloudflare_access", "bearer_token"]).default("bearer_token"),
    CF_TEAM_DOMAIN: OptionalNonEmptyString,
    CF_AUD: OptionalNonEmptyString,
    BEARER_TOKEN: OptionalNonEmptyString,
    MAX_RAM_MB: z.coerce.number().int().min(512).max(4096).default(1250),
    IDLE_SLEEP_SEC: z.coerce.number().int().min(60).max(3600).default(180),
    EPHEMERAL_TTL_SEC: z.coerce.number().int().min(60).max(3600).default(900),
    ALLOW_PRIVATE_NETWORK: BoolEnvSchema,
    ENABLE_STANDALONE_UI: BoolEnvSchema,
  })
  .superRefine((data, ctx) => {
    if (data.AUTH_MODE === "cloudflare_access") {
      if (!data.CF_TEAM_DOMAIN) {
        ctx.addIssue({
          code: "custom",
          path: ["CF_TEAM_DOMAIN"],
          message: "CF_TEAM_DOMAIN is required when AUTH_MODE=cloudflare_access",
        });
      } else {
        try {
          const parsed = new URL(data.CF_TEAM_DOMAIN);
          if (parsed.protocol !== "https:") {
            ctx.addIssue({
              code: "custom",
              path: ["CF_TEAM_DOMAIN"],
              message: "CF_TEAM_DOMAIN must use https://",
            });
          }
        } catch {
          ctx.addIssue({
            code: "custom",
            path: ["CF_TEAM_DOMAIN"],
            message: "CF_TEAM_DOMAIN must be a valid URL",
          });
        }
      }

      if (!data.CF_AUD || data.CF_AUD.length < 8) {
        ctx.addIssue({
          code: "custom",
          path: ["CF_AUD"],
          message: "CF_AUD (min 8 chars) is required when AUTH_MODE=cloudflare_access",
        });
      }
    }

    if (data.AUTH_MODE === "bearer_token") {
      if (!data.BEARER_TOKEN || data.BEARER_TOKEN.length < 16) {
        ctx.addIssue({
          code: "custom",
          path: ["BEARER_TOKEN"],
          message: "BEARER_TOKEN (min 16 chars) is required when AUTH_MODE=bearer_token",
        });
      }
    }
  });

/**
 * Loads and validates Firulais runtime configuration from environment variables.
 * @param {Record<string, string | undefined>} [env]
 */
export function loadConfig(env = process.env) {
  const parsed = RawConfigSchema.parse(env);
  const normalizedTeamDomain = parsed.CF_TEAM_DOMAIN
    ? parsed.CF_TEAM_DOMAIN.replace(/\/+$/, "")
    : undefined;

  return Object.freeze({
    port: parsed.PORT,
    xvncHost: parsed.XVNC_HOST,
    xvncPort: parsed.XVNC_PORT,
    profilesDir: parsed.PROFILES_DIR,
    downloadsDir: parsed.DOWNLOADS_DIR,
    authMode: parsed.AUTH_MODE,
    cfTeamDomain: normalizedTeamDomain,
    cfAud: parsed.CF_AUD,
    bearerToken: parsed.BEARER_TOKEN,
    maxRamMb: parsed.MAX_RAM_MB,
    idleSleepSec: parsed.IDLE_SLEEP_SEC,
    ephemeralTtlSec: parsed.EPHEMERAL_TTL_SEC,
    allowPrivateNetwork: parsed.ALLOW_PRIVATE_NETWORK,
    enableStandaloneUi: parsed.ENABLE_STANDALONE_UI,
  });
}
