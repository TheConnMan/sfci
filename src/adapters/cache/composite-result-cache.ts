import type { ResultCacheEntry, ResultCachePort } from "../../domain/types.ts";

/**
 * Two-tier ResultCachePort combining a fast local L1 cache (SQLite) with an optional
 * remote L2 cache (HTTP/R2/S3). Checks L1 first, queries L2 for misses, backfills L1
 * on L2 hits, and writes new passing results to both tiers.
 */
export class CompositeResultCache implements ResultCachePort {
  private readonly l1: ResultCachePort;
  private readonly l2: ResultCachePort | undefined;

  constructor(l1: ResultCachePort, l2?: ResultCachePort) {
    this.l1 = l1;
    this.l2 = l2;
  }

  async lookup(
    language: string,
    scope: string,
    testIds: readonly string[],
  ): Promise<Map<string, ResultCacheEntry[]>> {
    const out = await this.l1.lookup(language, scope, testIds);
    if (!this.l2) return out;

    const l2Map = await this.l2.lookup(language, scope, testIds);
    const backfill: ResultCacheEntry[] = [];
    for (const [testId, remoteEntries] of l2Map.entries()) {
      const localList = out.get(testId) ?? [];
      const localDigests = new Set(localList.map((e) => e.closureDigest));
      for (const re of remoteEntries) {
        if (!localDigests.has(re.closureDigest)) {
          localList.push(re);
          localDigests.add(re.closureDigest);
          backfill.push(re);
        }
      }
      if (localList.length > 0) out.set(testId, localList);
    }

    if (backfill.length > 0) {
      await this.l1.store(backfill);
    }
    return out;
  }

  async store(entries: readonly ResultCacheEntry[]): Promise<void> {
    if (entries.length === 0) return;
    await this.l1.store(entries);
    if (this.l2) {
      await this.l2.store(entries);
    }
  }
}
