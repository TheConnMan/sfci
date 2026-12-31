import * as NodeCrypto from "node:crypto";
import type { ResultCacheEntry, ResultCachePort } from "../../domain/types.ts";
import {
  collectSecretNeedles,
  findLeakedSecretInJson,
  redactTextWithNeedles,
} from "../shared/secret-scrub.ts";
import { validateResultCacheEntry } from "./sqlite-result-cache.ts";

export interface HttpResultCacheOptions {
  baseUrl: string;
  token?: string | undefined;
  hmacKey?: string | undefined;
  lookupTimeoutMs?: number | undefined;
  storeTimeoutMs?: number | undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function signPayload(hmacKey: string, payload: string): string {
  return NodeCrypto.createHmac("sha256", hmacKey).update(payload, "utf-8").digest("hex");
}

function verifySignature(hmacKey: string, payload: string, sig: string): boolean {
  const expected = signPayload(hmacKey, payload);
  if (expected.length !== sig.length) return false;
  return NodeCrypto.timingSafeEqual(Buffer.from(expected, "utf-8"), Buffer.from(sig, "utf-8"));
}

/**
 * Optional HMAC-authenticated remote HTTP/S3/R2-worker result cache adapter for cross-PR
 * and local-to-CI test result reuse.
 *
 * Protocol:
 * - POST <baseUrl>/v1/lookup  { language, scope, testIds } -> { entries: [{ entry, sig? }] }
 * - POST <baseUrl>/v1/store   { entries: [{ entry, sig? }] } -> 2xx
 *
 * Strictly fail-open on timeouts, network errors, invalid JSON, or HMAC signature mismatch.
 */
export class HttpResultCache implements ResultCachePort {
  private readonly baseUrl: string;
  private readonly token: string | undefined;
  private readonly hmacKey: string | undefined;
  private readonly lookupTimeoutMs: number;
  private readonly storeTimeoutMs: number;

  constructor(opts: HttpResultCacheOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.token = opts.token;
    this.hmacKey = opts.hmacKey;
    this.lookupTimeoutMs = opts.lookupTimeoutMs ?? 3000;
    this.storeTimeoutMs = opts.storeTimeoutMs ?? 5000;
  }

  private headers(): Record<string, string> {
    const out: Record<string, string> = {
      "content-type": "application/json",
    };
    if (this.token) {
      out["authorization"] = `Bearer ${this.token}`;
    }
    return out;
  }

  async lookup(
    language: string,
    scope: string,
    testIds: readonly string[],
  ): Promise<Map<string, ResultCacheEntry[]>> {
    const out = new Map<string, ResultCacheEntry[]>();
    if (testIds.length === 0) return out;
    try {
      const res = await fetch(`${this.baseUrl}/v1/lookup`, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify({ language, scope, testIds }),
        signal: AbortSignal.timeout(this.lookupTimeoutMs),
      });
      if (!res.ok) return out;
      const body: unknown = await res.json();
      if (!isRecord(body) || !Array.isArray(body["entries"])) return out;
      for (const item of body["entries"]) {
        if (!isRecord(item)) continue;
        const rawEntry = item["entry"];
        const validated = validateResultCacheEntry(rawEntry);
        if (!validated) continue;
        if (this.hmacKey) {
          const sig = item["sig"];
          if (
            typeof sig !== "string" ||
            !verifySignature(this.hmacKey, JSON.stringify(validated), sig)
          ) {
            continue;
          }
        }
        const existing = out.get(validated.testId) ?? [];
        existing.push(validated);
        out.set(validated.testId, existing);
      }
      return out;
    } catch {
      return out;
    }
  }

  async store(entries: readonly ResultCacheEntry[]): Promise<void> {
    if (entries.length === 0) return;
    const needles = collectSecretNeedles();
    const wrapped: Array<{ entry: ResultCacheEntry; sig?: string | undefined }> = [];

    for (const raw of entries) {
      const entry = validateResultCacheEntry(raw);
      if (!entry || entry.record.unskippable) continue;
      if (
        redactTextWithNeedles(entry.testId, needles).changed ||
        redactTextWithNeedles(entry.name, needles).changed
      ) {
        continue;
      }
      const serialized = JSON.stringify(entry);
      if (findLeakedSecretInJson(serialized, needles) !== undefined) continue;
      wrapped.push(
        this.hmacKey ? { entry, sig: signPayload(this.hmacKey, serialized) } : { entry },
      );
    }
    if (wrapped.length === 0) return;

    try {
      await fetch(`${this.baseUrl}/v1/store`, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify({ entries: wrapped }),
        signal: AbortSignal.timeout(this.storeTimeoutMs),
      });
    } catch {
      // Fail open: remote cache write failure never breaks CI
    }
  }
}
