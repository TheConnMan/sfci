import { isSecretEnvKey } from "../../domain/selector.ts";
import { sha16 } from "./crypto.ts";

export interface SecretNeedle {
  needle: string;
  envKey: string;
}

const URL_CRED_RE = /:\/\/[^/\s@"'\\]+:[^/\s@"'\\]+@/g;

function parseTrackedEnvKeys(): Set<string> {
  const raw = (
    process.env["SFCI_HMAC_TRACKED_ENV_KEYS"] ||
    process.env["SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"] ||
    ""
  ).trim();
  if (!raw) return new Set();
  if (raw.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return new Set(
          parsed
            .filter((item): item is string => typeof item === "string")
            .map((s) => s.trim())
            .filter(Boolean),
        );
      }
    } catch {
      // fall back to comma-separated parsing
    }
  }
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

export function collectSecretNeedles(): SecretNeedle[] {
  const map = new Map<string, string>();
  const trackedKeys = parseTrackedEnvKeys();
  for (const [k, v] of Object.entries(process.env)) {
    if (!v) continue;
    if (k === "SFCI_HMAC_TRACKED_ENV_KEYS" || k === "SFCI_INPUT_HMAC_TRACKED_ENV_KEYS") continue;
    const isHmac = k === "SFCI_HMAC_KEY";
    const isTracked = trackedKeys.has(k);
    if (!isHmac && !isTracked && !isSecretEnvKey(k)) continue;
    const minLen = isHmac ? 1 : isTracked ? 3 : 4;
    if (v.length < minLen) continue;

    const addVariants = (raw: string) => {
      const jsonEsc = JSON.stringify(raw).slice(1, -1);
      for (const cand of [raw, jsonEsc]) {
        if (cand.length >= minLen && !map.has(cand)) {
          map.set(cand, k);
        }
      }
    };

    addVariants(v);
    if (v.includes("\n") || v.includes("\r")) {
      for (const line of v.split(/\r?\n/)) {
        const stripped = line.trim();
        if (stripped.length >= 8) {
          addVariants(stripped);
        }
      }
    }
  }
  return [...map.entries()]
    .map(([needle, envKey]) => ({ needle, envKey }))
    .sort((a, b) => b.needle.length - a.needle.length);
}

export function redactTextWithNeedles(
  text: string,
  needles: readonly SecretNeedle[],
): { value: string; changed: boolean } {
  let out = text;
  let changed = false;
  for (const { needle } of needles) {
    if (out.includes(needle)) {
      out = out.replaceAll(needle, `<redacted:${sha16(needle).slice(0, 8)}>`);
      changed = true;
    }
  }
  if (URL_CRED_RE.test(out)) {
    URL_CRED_RE.lastIndex = 0;
    out = out.replace(URL_CRED_RE, "://<redacted>@");
    changed = true;
  }
  URL_CRED_RE.lastIndex = 0;
  return { value: out, changed };
}

export function findLeakedSecretInJson(
  serialized: string,
  needles: readonly SecretNeedle[],
): string | undefined {
  URL_CRED_RE.lastIndex = 0;
  if (URL_CRED_RE.test(serialized)) {
    URL_CRED_RE.lastIndex = 0;
    return "URL_CREDENTIALS";
  }
  for (const { needle, envKey } of needles) {
    if (serialized.includes(needle)) return envKey;
  }
  return undefined;
}
