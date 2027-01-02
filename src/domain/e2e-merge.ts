import type { TestRecord, UnskippableReason } from "./types.ts";

export interface SpanEdges {
  modules?: string[] | undefined;
  functions?: string[] | undefined;
  assets?: string[] | undefined;
  envKeys?: string[] | undefined;
  dirReads?: string[] | undefined;
  dbReads?: string[] | undefined;
  dbWrites?: string[] | undefined;
  mutates?: string[] | undefined;
  unskippable?: boolean | undefined;
  unskippableReason?: UnskippableReason | undefined;
}

export interface ServerEndpoint {
  host: string;
  port: number;
}

export interface ServerBootSpan extends SpanEdges {
  kind: "server_boot";
  serverId: string;
  host?: string | undefined;
  port?: number | undefined;
  endpoints?: ServerEndpoint[] | undefined;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
}

export interface SuiteSetupSpan extends SpanEdges {
  kind: "suite_setup";
  setupId: string;
  dependentTestIds?: string[] | undefined;
  storageStateAssets?: string[] | undefined;
}

export interface ServerRequestSpan extends SpanEdges {
  kind: "server_request";
  serverId: string;
  host?: string | undefined;
  port?: number | undefined;
  reqId?: string | undefined;
  testToken?: string | undefined;
  completed: boolean;
  isRedirect?: boolean | undefined;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
  mutatesState?: boolean | undefined;
}

export interface BrowserContextSpan extends SpanEdges {
  kind: "browser_context";
  contextId: string;
  testToken: string;
  workerId?: string | undefined;
  order?: number | undefined;
  mutatesState?: boolean | undefined;
  closedAfter?: boolean | undefined;
  storageStateAssets?: string[] | undefined;
}

export interface DbEventSpan {
  kind: "db_event";
  dbInstanceId: string;
  testToken?: string | undefined;
  serverId?: string | undefined;
  reqId?: string | undefined;
  workerId?: string | undefined;
  order?: number | undefined;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
  completedAtMs?: number | undefined;
  operation: "read" | "write" | "reset";
  tables?: string[] | undefined;
  resetKind?: "drop_schema_cascade" | "truncate" | "fresh_schema" | undefined;
}

export interface BackgroundFrameSpan extends SpanEdges {
  kind: "background_frame";
  serverId: string;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
  hasRepoCode: boolean;
  mutatesState?: boolean | undefined;
}

export interface SocketEventSpan {
  kind: "socket_event";
  testToken?: string | undefined;
  serverId?: string | undefined;
  host: string;
  port: number;
  hookedDbDriver: boolean;
  dbInstanceId?: string | undefined;
}

export type TraceSpan =
  | ServerBootSpan
  | SuiteSetupSpan
  | ServerRequestSpan
  | BrowserContextSpan
  | DbEventSpan
  | BackgroundFrameSpan
  | SocketEventSpan;

export interface ClientRequestRecord {
  testToken: string;
  reqId: string;
  host: string;
  port: number;
  finished?: boolean | undefined;
  serverId?: string | undefined;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
}

export interface TestTokenMeta {
  testId: string;
  workerId?: string | undefined;
  order?: number | undefined;
  startedAtMs?: number | undefined;
  endedAtMs?: number | undefined;
}

export type TokenMap = Record<string, string | TestTokenMeta>;

interface MutableTest {
  id: string;
  file: string;
  name: string;
  durationMs: number;
  modules: Set<string>;
  functions: Set<string>;
  assets: Set<string>;
  envKeys: Set<string>;
  dirReads: Set<string>;
  dbReads: Set<string>;
  dbWrites: Set<string>;
  mutates: Set<string>;
  unskippable: boolean;
  unskippableReason: UnskippableReason | undefined;
  skipped: boolean;
  workerId: string | undefined;
  order: number;
  startedAtMs: number | undefined;
  endedAtMs: number | undefined;
}

interface TimeWindow {
  start: number | undefined;
  end: number | undefined;
}

interface DbTimelineEvent {
  testId: string | undefined;
  serverId: string | undefined;
  workerId: string | undefined;
  order: number;
  seq: number;
  startMs: number | undefined;
  endMs: number | undefined;
  operation: "read" | "write" | "reset";
  tables: Set<string>;
  sourceEdges?: SpanEdges | undefined;
  unattributedReason?: UnskippableReason | undefined;
}

interface CausalEdge {
  from: string;
  to: string;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"]);

function normalizeEndpointKey(host: string, port: number): string {
  const lower = host.trim().toLowerCase();
  const normalizedHost = LOOPBACK_HOSTS.has(lower) ? "loopback" : lower;
  return `${normalizedHost}:${port}`;
}

function addAll(target: Set<string>, items: Iterable<string> | undefined): boolean {
  if (!items) return false;
  let changed = false;
  for (const item of items) {
    if (!target.has(item)) {
      target.add(item);
      changed = true;
    }
  }
  return changed;
}

function markUnskippable(target: MutableTest, reason: UnskippableReason): boolean {
  let changed = false;
  if (!target.unskippable) {
    target.unskippable = true;
    changed = true;
  }
  if (target.unskippableReason === undefined) {
    target.unskippableReason = reason;
    changed = true;
  }
  return changed;
}

function mergeSpanEdges(target: MutableTest, edges: SpanEdges): boolean {
  let changed = false;
  if (addAll(target.modules, edges.modules)) changed = true;
  if (addAll(target.functions, edges.functions)) changed = true;
  if (addAll(target.assets, edges.assets)) changed = true;
  if (addAll(target.envKeys, edges.envKeys)) changed = true;
  if (addAll(target.dirReads, edges.dirReads)) changed = true;
  if (addAll(target.dbReads, edges.dbReads)) changed = true;
  if (addAll(target.dbWrites, edges.dbWrites)) changed = true;
  if (addAll(target.mutates, edges.mutates)) changed = true;
  if (edges.unskippable) {
    if (markUnskippable(target, edges.unskippableReason ?? "unknown")) changed = true;
  }
  return changed;
}

function propagateCausalDeps(dest: MutableTest, src: MutableTest): boolean {
  let changed = false;
  if (addAll(dest.modules, src.modules)) changed = true;
  if (addAll(dest.functions, src.functions)) changed = true;
  if (addAll(dest.assets, src.assets)) changed = true;
  if (addAll(dest.envKeys, src.envKeys)) changed = true;
  if (addAll(dest.dirReads, src.dirReads)) changed = true;
  if (src.unskippable) {
    if (markUnskippable(dest, src.unskippableReason ?? "unknown")) changed = true;
  }
  return changed;
}

function spanTouchesRepoOrState(
  span: SpanEdges & { mutatesState?: boolean | undefined },
  extraMutating = false,
): boolean {
  return (
    extraMutating ||
    (span.modules?.length ?? 0) > 0 ||
    (span.functions?.length ?? 0) > 0 ||
    (span.assets?.length ?? 0) > 0 ||
    (span.envKeys?.length ?? 0) > 0 ||
    (span.dirReads?.length ?? 0) > 0 ||
    (span.dbReads?.length ?? 0) > 0 ||
    (span.dbWrites?.length ?? 0) > 0 ||
    (span.mutates?.length ?? 0) > 0 ||
    span.mutatesState === true ||
    span.unskippable === true
  );
}

function spanHasCodeOrAssetEdges(span: SpanEdges): boolean {
  return (
    (span.modules?.length ?? 0) > 0 ||
    (span.functions?.length ?? 0) > 0 ||
    (span.assets?.length ?? 0) > 0 ||
    (span.envKeys?.length ?? 0) > 0 ||
    (span.dirReads?.length ?? 0) > 0
  );
}

function spanMutatesState(
  span: SpanEdges & { mutatesState?: boolean | undefined },
  extraMutating = false,
): boolean {
  return (
    extraMutating ||
    span.mutatesState === true ||
    (span.dbWrites?.length ?? 0) > 0 ||
    (span.mutates?.length ?? 0) > 0
  );
}

function extendWindow(win: TimeWindow, start: number | undefined, end: number | undefined): void {
  if (start !== undefined) {
    win.start = win.start === undefined ? start : Math.min(win.start, start);
  }
  if (end !== undefined) {
    win.end = win.end === undefined ? end : Math.max(win.end, end);
  }
}

function windowsOverlap(a: TimeWindow, b: TimeWindow): boolean {
  if (
    a.start === undefined ||
    a.end === undefined ||
    b.start === undefined ||
    b.end === undefined
  ) {
    return true;
  }
  return a.start <= b.end && b.start <= a.end;
}

function windowIsAtOrAfter(testWin: TimeWindow, eventWin: TimeWindow): boolean {
  if (testWin.end === undefined || eventWin.start === undefined) {
    return true;
  }
  return testWin.end >= eventWin.start;
}

function parseDbTableRef(ref: string): { dbInstanceId: string; table: string } | undefined {
  const sep = ref.lastIndexOf("::");
  if (sep <= 0 || sep + 2 >= ref.length) return undefined;
  return {
    dbInstanceId: ref.slice(0, sep),
    table: ref.slice(sep + 2),
  };
}

function overlappingTables(writes: Set<string>, reads: Set<string>): Set<string> {
  const out = new Set<string>();
  if (writes.size === 0 || reads.size === 0) return out;
  if (writes.has("*") || reads.has("*")) {
    out.add("*");
    return out;
  }
  for (const t of writes) {
    if (reads.has(t)) out.add(t);
  }
  return out;
}

function resetCoversOverlap(resetTables: Set<string>, overlap: Set<string>): boolean {
  if (resetTables.has("*")) return true;
  if (overlap.has("*")) return false;
  for (const t of overlap) {
    if (!resetTables.has(t)) return false;
  }
  return true;
}

function compareOptionalNumbers(a: number | undefined, b: number | undefined): number {
  if (a !== undefined && b !== undefined) return a - b;
  if (a !== undefined) return -1;
  if (b !== undefined) return 1;
  return 0;
}

/**
 * Pure distributed trace merger for E2E test runs.
 *
 * Combines test records, backend/browser/DB/socket trace spans, client request records,
 * and opaque token mappings into closed, fail-open v3 TestRecords.
 */
export function mergeDistributedTraces(
  tests: readonly TestRecord[],
  spans: readonly TraceSpan[],
  clientRequests: readonly ClientRequestRecord[],
  tokenMap: TokenMap,
): TestRecord[] {
  const testOrder: string[] = [];
  const working = new Map<string, MutableTest>();
  const testWindows = new Map<string, TimeWindow>();

  for (let i = 0; i < tests.length; i++) {
    const t = tests[i];
    if (!t) continue;
    const existing = working.get(t.id);
    if (existing) {
      existing.durationMs += t.durationMs;
      addAll(existing.modules, t.modules);
      addAll(existing.functions, t.functions);
      addAll(existing.assets, t.assets);
      addAll(existing.envKeys, t.envKeys);
      addAll(existing.dirReads, t.dirReads);
      addAll(existing.dbReads, t.dbReads);
      addAll(existing.dbWrites, t.dbWrites);
      addAll(existing.mutates, t.mutates);
      if (t.unskippable) {
        markUnskippable(existing, t.unskippableReason ?? "unknown");
      }
      existing.skipped = existing.skipped && t.skipped === true;
      continue;
    }
    testOrder.push(t.id);
    working.set(t.id, {
      id: t.id,
      file: t.file,
      name: t.name,
      durationMs: t.durationMs,
      modules: new Set(t.modules),
      functions: new Set(t.functions),
      assets: new Set(t.assets),
      envKeys: new Set(t.envKeys),
      dirReads: new Set(t.dirReads),
      dbReads: new Set(t.dbReads ?? []),
      dbWrites: new Set(t.dbWrites ?? []),
      mutates: new Set(t.mutates ?? []),
      unskippable: t.unskippable,
      unskippableReason: t.unskippableReason,
      skipped: t.skipped === true,
      workerId: undefined,
      order: testOrder.length - 1,
      startedAtMs: undefined,
      endedAtMs: undefined,
    });
    testWindows.set(t.id, { start: undefined, end: undefined });
  }

  const tokenToTestId = new Map<string, string>();
  for (const [token, entry] of Object.entries(tokenMap)) {
    const meta: TestTokenMeta = typeof entry === "string" ? { testId: entry } : entry;
    if (!working.has(meta.testId)) continue;
    tokenToTestId.set(token, meta.testId);
    const mt = working.get(meta.testId);
    if (!mt) continue;
    if (meta.workerId !== undefined) mt.workerId = meta.workerId;
    if (meta.order !== undefined) mt.order = meta.order;
    if (meta.startedAtMs !== undefined) mt.startedAtMs = meta.startedAtMs;
    if (meta.endedAtMs !== undefined) mt.endedAtMs = meta.endedAtMs;
    const win = testWindows.get(meta.testId);
    if (win) extendWindow(win, meta.startedAtMs, meta.endedAtMs);
  }

  // Partition spans by discriminant
  const bootSpans: ServerBootSpan[] = [];
  const suiteSetupSpans: SuiteSetupSpan[] = [];
  const requestSpans: ServerRequestSpan[] = [];
  const browserContextSpans: BrowserContextSpan[] = [];
  const dbEventSpans: DbEventSpan[] = [];
  const backgroundSpans: BackgroundFrameSpan[] = [];
  const socketSpans: SocketEventSpan[] = [];

  const endpointToServerId = new Map<string, string>();
  const serverEndpoints = new Map<string, Set<string>>();
  const knownServerIds = new Set<string>();

  const registerServerEndpoint = (serverId: string, host: string, port: number): void => {
    const epKey = normalizeEndpointKey(host, port);
    if (!endpointToServerId.has(epKey)) {
      endpointToServerId.set(epKey, serverId);
    }
    let eps = serverEndpoints.get(serverId);
    if (!eps) {
      eps = new Set();
      serverEndpoints.set(serverId, eps);
    }
    eps.add(epKey);
  };

  for (const span of spans) {
    switch (span.kind) {
      case "server_boot":
        bootSpans.push(span);
        knownServerIds.add(span.serverId);
        if (span.host !== undefined && span.port !== undefined) {
          registerServerEndpoint(span.serverId, span.host, span.port);
        }
        if (span.endpoints) {
          for (const ep of span.endpoints) {
            registerServerEndpoint(span.serverId, ep.host, ep.port);
          }
        }
        break;
      case "suite_setup":
        suiteSetupSpans.push(span);
        break;
      case "server_request":
        requestSpans.push(span);
        knownServerIds.add(span.serverId);
        if (span.host !== undefined && span.port !== undefined) {
          registerServerEndpoint(span.serverId, span.host, span.port);
        }
        break;
      case "browser_context":
        browserContextSpans.push(span);
        break;
      case "db_event":
        dbEventSpans.push(span);
        break;
      case "background_frame":
        backgroundSpans.push(span);
        break;
      case "socket_event":
        socketSpans.push(span);
        break;
    }
  }

  // Track reqIds that performed DB writes so linked server_requests are known mutators
  const mutatingReqIds = new Set<string>();
  for (const ev of dbEventSpans) {
    if (ev.operation === "write" && ev.reqId) {
      mutatingReqIds.add(ev.reqId);
    }
  }

  // 1. Suite setup / globalSetup / setup-project closure + storageState assets
  const setupSpanById = new Map<string, SuiteSetupSpan>();
  for (const setup of suiteSetupSpans) {
    setupSpanById.set(setup.setupId, setup);
    const targets = setup.dependentTestIds ?? testOrder;
    for (const tid of targets) {
      const mt = working.get(tid);
      if (!mt) continue;
      mergeSpanEdges(mt, setup);
      addAll(mt.assets, setup.storageStateAssets);
    }
  }

  // Track server <-> test contact sets
  const serverTests = new Map<string, Set<string>>();
  const linkTestToServer = (testId: string, serverId: string): void => {
    let set = serverTests.get(serverId);
    if (!set) {
      set = new Set();
      serverTests.set(serverId, set);
    }
    set.add(testId);
  };

  // Index server_request spans by reqId
  const serverReqByReqId = new Map<string, ServerRequestSpan[]>();
  const reqIdToTestIds = new Map<string, Set<string>>();
  const recordReqIdTestId = (reqId: string, testId: string): void => {
    let set = reqIdToTestIds.get(reqId);
    if (!set) {
      set = new Set();
      reqIdToTestIds.set(reqId, set);
    }
    set.add(testId);
  };
  const resolveUniqueReqIdTestId = (reqId: string): string | undefined => {
    const set = reqIdToTestIds.get(reqId);
    if (set?.size !== 1) return undefined;
    for (const id of set) return id;
    return undefined;
  };

  for (const sr of requestSpans) {
    if (sr.reqId) {
      const list = serverReqByReqId.get(sr.reqId);
      if (list) list.push(sr);
      else serverReqByReqId.set(sr.reqId, [sr]);
    }
  }

  const serverRequestMatchesClientEndpoint = (
    sr: ServerRequestSpan,
    cr: ClientRequestRecord,
    crEpKey: string,
    knownServerId: string | undefined,
  ): boolean => {
    if (cr.serverId !== undefined && sr.serverId !== cr.serverId) {
      return false;
    }
    if (sr.host !== undefined && sr.port !== undefined) {
      return normalizeEndpointKey(sr.host, sr.port) === crEpKey;
    }
    const eps = serverEndpoints.get(sr.serverId);
    if (eps && eps.size > 0) {
      return eps.has(crEpKey);
    }
    if (knownServerId !== undefined) {
      return sr.serverId === knownServerId;
    }
    return false;
  };

  // Track DB timeline events emitted from spans so TestRecord fallback never drops or duplicates them
  const eventsByDb = new Map<string, DbTimelineEvent[]>();
  const emittedDbKeys = new Set<string>();
  let eventSeq = 0;

  const pushDbEvent = (dbInstanceId: string, ev: DbTimelineEvent): void => {
    const list = eventsByDb.get(dbInstanceId);
    if (list) list.push(ev);
    else eventsByDb.set(dbInstanceId, [ev]);
  };

  const emitSpanDbRefs = (
    testId: string | undefined,
    serverId: string | undefined,
    refs: readonly string[] | undefined,
    operation: "read" | "write",
    startMs: number | undefined,
    endMs: number | undefined,
    sourceEdges?: SpanEdges | undefined,
    unattributedReason?: UnskippableReason | undefined,
    orderOverride?: number | undefined,
  ): void => {
    if (!refs || refs.length === 0) return;
    const mt = testId ? working.get(testId) : undefined;
    const grouped = new Map<string, Set<string>>();
    for (const ref of refs) {
      const parsed = parseDbTableRef(ref);
      if (!parsed) continue;
      let set = grouped.get(parsed.dbInstanceId);
      if (!set) {
        set = new Set();
        grouped.set(parsed.dbInstanceId, set);
      }
      set.add(parsed.table);
      if (testId) {
        emittedDbKeys.add(`${testId}\0${parsed.dbInstanceId}\0${operation}\0${parsed.table}`);
      }
    }
    for (const [dbId, tables] of grouped.entries()) {
      pushDbEvent(dbId, {
        testId,
        serverId,
        workerId: mt?.workerId,
        order: orderOverride ?? mt?.order ?? eventSeq,
        seq: eventSeq++,
        startMs: startMs ?? mt?.startedAtMs,
        endMs: endMs ?? mt?.endedAtMs,
        operation,
        tables,
        ...(sourceEdges !== undefined ? { sourceEdges } : {}),
        ...(unattributedReason !== undefined ? { unattributedReason } : {}),
      });
    }
  };

  // 2. Per-request completeness via X-SFCI-Req-Id (enforcing endpoint identity & valid tokens)
  const attributedServerSpans = new Set<ServerRequestSpan>();
  const unresolvableClientReqs: ClientRequestRecord[] = [];

  for (const cr of clientRequests) {
    const setupForCr = setupSpanById.get(cr.testToken);
    if (setupForCr) {
      const targets = setupForCr.dependentTestIds ?? testOrder;
      const epKey = normalizeEndpointKey(cr.host, cr.port);
      const knownServerId = cr.serverId ?? endpointToServerId.get(epKey);
      const rawMatches = serverReqByReqId.get(cr.reqId) ?? [];
      const matches = rawMatches.filter((sr) =>
        serverRequestMatchesClientEndpoint(sr, cr, epKey, knownServerId),
      );
      if (matches.length === 0) {
        const isInstrumented = knownServerId !== undefined && knownServerIds.has(knownServerId);
        for (const tid of targets) {
          const mt = working.get(tid);
          if (mt) {
            if (knownServerId) linkTestToServer(tid, knownServerId);
            markUnskippable(
              mt,
              isInstrumented ? "incomplete-server-trace" : "uninstrumented-server",
            );
          }
        }
        continue;
      }
      let allCompleted =
        cr.finished !== false ||
        (matches.length > 0 &&
          matches.every((sr) => sr.completed === true && sr.isRedirect !== true));
      for (const sr of matches) {
        attributedServerSpans.add(sr);
        if (sr.completed !== true) allCompleted = false;
        for (const tid of targets) {
          const mt = working.get(tid);
          if (!mt) continue;
          linkTestToServer(tid, sr.serverId);
          mergeSpanEdges(mt, sr);
        }
      }
      if (!allCompleted) {
        for (const tid of targets) {
          const mt = working.get(tid);
          if (mt) markUnskippable(mt, "incomplete-server-trace");
        }
      }
      continue;
    }

    const testId = tokenToTestId.get(cr.testToken);
    if (!testId) {
      unresolvableClientReqs.push(cr);
      continue;
    }
    const mt = working.get(testId);
    if (!mt) continue;

    recordReqIdTestId(cr.reqId, testId);
    const win = testWindows.get(testId);
    if (win) extendWindow(win, cr.startedAtMs, cr.endedAtMs);

    const epKey = normalizeEndpointKey(cr.host, cr.port);
    const knownServerId = cr.serverId ?? endpointToServerId.get(epKey);
    if (knownServerId) {
      linkTestToServer(testId, knownServerId);
    }

    const rawMatches = serverReqByReqId.get(cr.reqId) ?? [];
    const endpointMatches = rawMatches.filter((sr) =>
      serverRequestMatchesClientEndpoint(sr, cr, epKey, knownServerId),
    );
    const exactTokenMatches: ServerRequestSpan[] = [];
    const tokenlessMatches: ServerRequestSpan[] = [];
    const mismatchedTokenMatches: ServerRequestSpan[] = [];
    for (const sr of endpointMatches) {
      const srHasValidToken =
        sr.testToken !== undefined && sr.testToken.length > 0 && tokenToTestId.has(sr.testToken);
      if (!srHasValidToken) {
        tokenlessMatches.push(sr);
      } else if (sr.testToken === cr.testToken) {
        exactTokenMatches.push(sr);
      } else {
        mismatchedTokenMatches.push(sr);
      }
    }
    const matches =
      exactTokenMatches.length > 0
        ? [...exactTokenMatches, ...tokenlessMatches]
        : tokenlessMatches.length > 0
          ? tokenlessMatches
          : mismatchedTokenMatches;
    if (matches.length === 0) {
      const isInstrumented = knownServerId !== undefined && knownServerIds.has(knownServerId);
      markUnskippable(mt, isInstrumented ? "incomplete-server-trace" : "uninstrumented-server");
      continue;
    }

    let allCompleted =
      cr.finished !== false ||
      (matches.length > 0 &&
        matches.every((sr) => sr.completed === true && sr.isRedirect !== true));
    for (const sr of matches) {
      linkTestToServer(testId, sr.serverId);
      mergeSpanEdges(mt, sr);
      emitSpanDbRefs(testId, sr.serverId, sr.dbReads, "read", sr.startedAtMs, sr.endedAtMs);
      emitSpanDbRefs(testId, sr.serverId, sr.dbWrites, "write", sr.startedAtMs, sr.endedAtMs);
      if (win) extendWindow(win, sr.startedAtMs, sr.endedAtMs);
      if (sr.completed !== true) {
        allCompleted = false;
      }

      const srHasValidToken =
        sr.testToken !== undefined && sr.testToken.length > 0 && tokenToTestId.has(sr.testToken);
      if (!srHasValidToken) {
        // Tokenless or stale-token server_request: keep eligible for step 4 conservative attribution
        const isMutating = spanMutatesState(
          sr,
          sr.reqId !== undefined && mutatingReqIds.has(sr.reqId),
        );
        if (isMutating) {
          markUnskippable(mt, "unattributed-request");
        }
        continue;
      }

      attributedServerSpans.add(sr);
      if (sr.testToken !== cr.testToken) {
        allCompleted = false;
        const otherTestId = sr.testToken ? tokenToTestId.get(sr.testToken) : undefined;
        const otherMt = otherTestId ? working.get(otherTestId) : undefined;
        if (otherMt) {
          linkTestToServer(otherMt.id, sr.serverId);
          mergeSpanEdges(otherMt, sr);
          markUnskippable(otherMt, "incomplete-server-trace");
        }
      }
    }

    if (!allCompleted) {
      markUnskippable(mt, "incomplete-server-trace");
    }
  }

  // Also merge any validly-tokenized server_request spans not already matched via clientRequests
  for (const sr of requestSpans) {
    if (attributedServerSpans.has(sr)) continue;
    if (sr.testToken && setupSpanById.has(sr.testToken)) {
      const setup = setupSpanById.get(sr.testToken);
      if (setup) {
        attributedServerSpans.add(sr);
        const targets = setup.dependentTestIds ?? testOrder;
        for (const tid of targets) {
          const mt = working.get(tid);
          if (!mt) continue;
          linkTestToServer(tid, sr.serverId);
          mergeSpanEdges(mt, sr);
          if (!sr.completed) markUnskippable(mt, "incomplete-server-trace");
        }
        continue;
      }
    }
    if (!sr.testToken || !tokenToTestId.has(sr.testToken)) continue;
    const testId = tokenToTestId.get(sr.testToken);
    if (!testId) continue;
    const mt = working.get(testId);
    if (!mt) continue;
    attributedServerSpans.add(sr);
    linkTestToServer(testId, sr.serverId);
    mergeSpanEdges(mt, sr);
    emitSpanDbRefs(testId, sr.serverId, sr.dbReads, "read", sr.startedAtMs, sr.endedAtMs);
    emitSpanDbRefs(testId, sr.serverId, sr.dbWrites, "write", sr.startedAtMs, sr.endedAtMs);
    const win = testWindows.get(testId);
    if (win) extendWindow(win, sr.startedAtMs, sr.endedAtMs);
    if (sr.reqId) recordReqIdTestId(sr.reqId, testId);
    if (!sr.completed) {
      markUnskippable(mt, "incomplete-server-trace");
    }
  }

  // Fail open conservatively for any clientRequest whose testToken is missing from tokenMap
  for (const cr of unresolvableClientReqs) {
    const epKey = normalizeEndpointKey(cr.host, cr.port);
    const knownServerId = cr.serverId ?? endpointToServerId.get(epKey);
    const contacted = knownServerId ? serverTests.get(knownServerId) : undefined;
    const candidates = contacted && contacted.size > 0 ? [...contacted] : testOrder;
    const reqWin: TimeWindow = { start: cr.startedAtMs, end: cr.endedAtMs };
    for (const tid of candidates) {
      const mt = working.get(tid);
      if (!mt) continue;
      const tWin = testWindows.get(tid) ?? { start: undefined, end: undefined };
      if (!windowsOverlap(tWin, reqWin) && !windowIsAtOrAfter(tWin, reqWin)) continue;
      markUnskippable(mt, "unattributed-request");
    }
  }

  // 3. Merge __server_boot__ into every test contacting that server, and emit boot dbWrites to DB timelines
  for (const boot of bootSpans) {
    emitSpanDbRefs(
      undefined,
      boot.serverId,
      boot.dbWrites,
      "write",
      boot.startedAtMs,
      boot.endedAtMs,
      boot,
      spanHasCodeOrAssetEdges(boot) ? undefined : "unattributed-request",
      -1,
    );
    const contacted = serverTests.get(boot.serverId);
    if (!contacted) continue;
    for (const tid of contacted) {
      const mt = working.get(tid);
      if (mt) mergeSpanEdges(mt, boot);
    }
  }

  // Emit suite_setup dbWrites onto DB timelines so readers outside dependentTestIds still inherit them
  for (const setup of suiteSetupSpans) {
    emitSpanDbRefs(
      undefined,
      undefined,
      setup.dbWrites,
      "write",
      undefined,
      undefined,
      setup,
      spanHasCodeOrAssetEdges(setup) ? undefined : "unattributed-request",
      -1,
    );
  }

  // 4. Tokenless OR unresolvable-token post-boot server requests touching repo code or mutating state
  for (const sr of requestSpans) {
    if (attributedServerSpans.has(sr)) continue;
    const linkedDbWrite = sr.reqId !== undefined && mutatingReqIds.has(sr.reqId);
    if (!spanTouchesRepoOrState(sr, linkedDbWrite)) continue;

    // Put tokenless server_request dbWrites on the per-dbInstanceId timeline so readers on other servers inherit them
    emitSpanDbRefs(
      undefined,
      sr.serverId,
      sr.dbWrites,
      "write",
      sr.startedAtMs,
      sr.endedAtMs,
      sr,
      "unattributed-request",
    );

    const mutates = spanMutatesState(sr, linkedDbWrite);
    const spanWin: TimeWindow = { start: sr.startedAtMs, end: sr.endedAtMs };
    const contacted = serverTests.get(sr.serverId);
    const candidates = contacted && contacted.size > 0 ? [...contacted] : testOrder;

    for (const tid of candidates) {
      const mt = working.get(tid);
      if (!mt) continue;
      const tWin = testWindows.get(tid) ?? { start: undefined, end: undefined };
      const applies = mutates
        ? windowsOverlap(tWin, spanWin) || windowIsAtOrAfter(tWin, spanWin)
        : windowsOverlap(tWin, spanWin);
      if (!applies) continue;

      mergeSpanEdges(mt, sr);
      if (mutates) {
        markUnskippable(mt, "unattributed-request");
      }
    }
  }

  // 5. Background / context-less frames
  for (const bg of backgroundSpans) {
    const mutates = spanMutatesState(bg);
    if (!bg.hasRepoCode && !mutates && !bg.unskippable && (bg.assets?.length ?? 0) === 0) {
      // Stdlib / framework-only context-less frame: safely ignored
      continue;
    }
    // Emit background_frame dbWrites onto DB timelines even when no test contacted bg.serverId directly
    emitSpanDbRefs(
      undefined,
      bg.serverId,
      bg.dbWrites,
      "write",
      bg.startedAtMs,
      bg.endedAtMs,
      bg,
      "background-worker",
    );
    const contacted = serverTests.get(bg.serverId);
    if (!contacted || contacted.size === 0) continue;
    for (const tid of contacted) {
      const mt = working.get(tid);
      if (!mt) continue;
      mergeSpanEdges(mt, bg);
      if (mutates) {
        markUnskippable(mt, "background-worker");
      }
    }
  }

  // 6. Hooked DB driver vs raw external socket taint release (endpoint-wide completeness)
  const socketsByEndpoint = new Map<string, SocketEventSpan[]>();
  for (const sock of socketSpans) {
    const epKey = normalizeEndpointKey(sock.host, sock.port);
    const list = socketsByEndpoint.get(epKey);
    if (list) list.push(sock);
    else socketsByEndpoint.set(epKey, [sock]);
  }
  for (const group of socketsByEndpoint.values()) {
    const allHooked = group.every((s) => s.hookedDbDriver);
    if (allHooked) continue;
    // Partially hooked endpoint: NEVER release external-socket for ANY caller on this endpoint
    for (const sock of group) {
      if (sock.testToken) {
        const tid = tokenToTestId.get(sock.testToken);
        const mt = tid ? working.get(tid) : undefined;
        if (mt) markUnskippable(mt, "external-socket");
      } else if (sock.serverId) {
        const contacted = serverTests.get(sock.serverId);
        if (contacted) {
          for (const tid of contacted) {
            const mt = working.get(tid);
            if (mt) markUnskippable(mt, "external-socket");
          }
        }
      }
    }
  }

  // Collect all cross-channel causal edges (BrowserContext + DB R/W) for global fixed-point closure
  const causalEdges: CausalEdge[] = [];

  // 7. Shared Page / BrowserContext mutation propagation edges
  const spansByContext = new Map<string, Array<{ span: BrowserContextSpan; idx: number }>>();
  for (let i = 0; i < browserContextSpans.length; i++) {
    const span = browserContextSpans[i];
    if (!span) continue;
    const list = spansByContext.get(span.contextId);
    if (list) list.push({ span, idx: i });
    else spansByContext.set(span.contextId, [{ span, idx: i }]);
  }

  for (const entries of spansByContext.values()) {
    entries.sort((a, b) => {
      const ordCmp = compareOptionalNumbers(a.span.order, b.span.order);
      return ordCmp !== 0 ? ordCmp : a.idx - b.idx;
    });

    const priorMutatorIds: string[] = [];
    for (const { span } of entries) {
      const testId = tokenToTestId.get(span.testToken);
      const mt = testId ? working.get(testId) : undefined;
      if (mt) {
        mergeSpanEdges(mt, span);
        addAll(mt.assets, span.storageStateAssets);
        for (const prevId of priorMutatorIds) {
          if (prevId !== mt.id) {
            causalEdges.push({ from: prevId, to: mt.id });
          }
        }
        const didMutate =
          span.mutatesState === true || (span.mutates?.length ?? 0) > 0 || mt.mutates.size > 0;
        if (didMutate) {
          priorMutatorIds.push(mt.id);
        }
      }
      if (span.closedAfter === true) {
        priorMutatorIds.length = 0;
      }
    }
  }

  // 8. DB table R/W causal edges per dbInstanceId with reset barriers and unattributed write handling
  for (const ev of dbEventSpans) {
    const resolvedTestId =
      (ev.testToken ? tokenToTestId.get(ev.testToken) : undefined) ??
      (ev.reqId ? resolveUniqueReqIdTestId(ev.reqId) : undefined);
    const mt = resolvedTestId ? working.get(resolvedTestId) : undefined;
    const rawTables =
      ev.tables && ev.tables.length > 0
        ? ev.tables
        : ev.operation === "reset"
          ? ev.resetKind === "drop_schema_cascade" || ev.resetKind === "fresh_schema"
            ? ["*"]
            : []
          : ["*"];
    const tableSet = new Set(rawTables);

    if (mt) {
      if (ev.operation === "read") {
        for (const tbl of tableSet) {
          mt.dbReads.add(`${ev.dbInstanceId}::${tbl}`);
          emittedDbKeys.add(`${mt.id}\0${ev.dbInstanceId}\0read\0${tbl}`);
        }
      } else if (ev.operation === "write") {
        for (const tbl of tableSet) {
          mt.dbWrites.add(`${ev.dbInstanceId}::${tbl}`);
          emittedDbKeys.add(`${mt.id}\0${ev.dbInstanceId}\0write\0${tbl}`);
        }
      }
    } else if (ev.operation === "write") {
      // Unattributed DB write: conservatively taint overlapping/subsequent tests on that server
      const contacted = ev.serverId ? serverTests.get(ev.serverId) : undefined;
      if (contacted && contacted.size > 0) {
        const evWin: TimeWindow = {
          start: ev.startedAtMs ?? ev.completedAtMs ?? ev.endedAtMs,
          end: ev.completedAtMs ?? ev.endedAtMs ?? ev.startedAtMs,
        };
        for (const tid of contacted) {
          const targetMt = working.get(tid);
          if (!targetMt) continue;
          const tWin = testWindows.get(tid) ?? { start: undefined, end: undefined };
          if (windowsOverlap(tWin, evWin) || windowIsAtOrAfter(tWin, evWin)) {
            markUnskippable(targetMt, "unattributed-request");
          }
        }
      }
    }

    pushDbEvent(ev.dbInstanceId, {
      testId: resolvedTestId,
      serverId: ev.serverId,
      workerId: ev.workerId ?? mt?.workerId,
      order: ev.order ?? mt?.order ?? eventSeq,
      seq: eventSeq++,
      startMs: ev.startedAtMs ?? mt?.startedAtMs,
      endMs: ev.completedAtMs ?? ev.endedAtMs ?? mt?.endedAtMs,
      operation: ev.operation,
      tables: tableSet,
      ...(resolvedTestId === undefined && ev.operation === "write"
        ? { unattributedReason: "unattributed-request" as const }
        : {}),
    });
  }

  // Include any remaining dbReads / dbWrites recorded on TestRecords not already emitted from spans
  for (const tid of testOrder) {
    const mt = working.get(tid);
    if (!mt) continue;
    const readsByDb = new Map<string, Set<string>>();
    const writesByDb = new Map<string, Set<string>>();
    for (const ref of mt.dbReads) {
      const parsed = parseDbTableRef(ref);
      if (!parsed) continue;
      if (emittedDbKeys.has(`${tid}\0${parsed.dbInstanceId}\0read\0${parsed.table}`)) continue;
      let set = readsByDb.get(parsed.dbInstanceId);
      if (!set) {
        set = new Set();
        readsByDb.set(parsed.dbInstanceId, set);
      }
      set.add(parsed.table);
    }
    for (const ref of mt.dbWrites) {
      const parsed = parseDbTableRef(ref);
      if (!parsed) continue;
      if (emittedDbKeys.has(`${tid}\0${parsed.dbInstanceId}\0write\0${parsed.table}`)) continue;
      let set = writesByDb.get(parsed.dbInstanceId);
      if (!set) {
        set = new Set();
        writesByDb.set(parsed.dbInstanceId, set);
      }
      set.add(parsed.table);
    }

    for (const [dbId, tables] of readsByDb.entries()) {
      pushDbEvent(dbId, {
        testId: tid,
        serverId: undefined,
        workerId: mt.workerId,
        order: mt.order,
        seq: eventSeq++,
        startMs: mt.startedAtMs,
        endMs: mt.endedAtMs,
        operation: "read",
        tables,
      });
    }
    for (const [dbId, tables] of writesByDb.entries()) {
      pushDbEvent(dbId, {
        testId: tid,
        serverId: undefined,
        workerId: mt.workerId,
        order: mt.order,
        seq: eventSeq++,
        startMs: mt.startedAtMs,
        endMs: mt.endedAtMs,
        operation: "write",
        tables,
      });
    }
  }

  const applyWriteToReader = (writeEv: DbTimelineEvent, readerMt: MutableTest): void => {
    if (writeEv.testId !== undefined) {
      if (writeEv.testId !== readerMt.id) {
        causalEdges.push({ from: writeEv.testId, to: readerMt.id });
      }
      return;
    }
    if (writeEv.sourceEdges !== undefined) {
      mergeSpanEdges(readerMt, writeEv.sourceEdges);
    }
    if (writeEv.unattributedReason !== undefined) {
      markUnskippable(readerMt, writeEv.unattributedReason);
    }
  };

  for (const events of eventsByDb.values()) {
    const distinctWorkers = new Set<string>();
    let hasMissingWorkerOnNonBootEvent = false;
    let hasUntimedNonBootEvent = false;
    let hasOverlappingWindows = false;
    const timedIntervals: Array<{ key: string | undefined; start: number; end: number }> = [];
    for (const ev of events) {
      if (ev.operation === "reset") continue;
      const isBootOrSetup = ev.testId === undefined && ev.order === -1;
      if (!isBootOrSetup) {
        if (ev.workerId !== undefined) {
          distinctWorkers.add(ev.workerId);
        } else {
          hasMissingWorkerOnNonBootEvent = true;
        }
      }
      const tWin = ev.testId !== undefined ? testWindows.get(ev.testId) : undefined;
      const evStart = ev.startMs ?? ev.endMs;
      const evEnd = ev.endMs ?? ev.startMs;
      const start =
        tWin?.start !== undefined && evStart !== undefined
          ? Math.min(tWin.start, evStart)
          : (tWin?.start ?? evStart);
      const end =
        tWin?.end !== undefined && evEnd !== undefined
          ? Math.max(tWin.end, evEnd)
          : (tWin?.end ?? evEnd);
      if (start !== undefined && end !== undefined) {
        for (const prev of timedIntervals) {
          const sameAttributedTest =
            ev.testId !== undefined && prev.key !== undefined && prev.key === ev.testId;
          if (!sameAttributedTest && prev.start <= end && start <= prev.end) {
            hasOverlappingWindows = true;
            break;
          }
        }
        timedIntervals.push({ key: ev.testId, start, end });
      } else if (!isBootOrSetup) {
        hasUntimedNonBootEvent = true;
      }
    }

    const provenSingleWorker = distinctWorkers.size === 1 && !hasMissingWorkerOnNonBootEvent;
    const provenDisjointTimed =
      distinctWorkers.size === 0 && !hasUntimedNonBootEvent && !hasOverlappingWindows;
    const isSingleWorkerSequential =
      (provenSingleWorker && !hasOverlappingWindows) || provenDisjointTimed;

    if (isSingleWorkerSequential) {
      // Sequential within a single worker: sort by timestamp when both have timestamps, else by order
      events.sort((a, b) => {
        const aTime = a.endMs ?? a.startMs;
        const bTime = b.endMs ?? b.startMs;
        if (aTime !== undefined && bTime !== undefined && aTime !== bTime) {
          return aTime - bTime;
        }
        if (a.order !== b.order) return a.order - b.order;
        return a.seq - b.seq;
      });

      const writersByTable = new Map<string, Set<DbTimelineEvent>>();
      const wildcardWriters = new Set<DbTimelineEvent>();

      for (const ev of events) {
        if (ev.operation === "reset") {
          if (ev.tables.has("*")) {
            writersByTable.clear();
            wildcardWriters.clear();
          } else {
            for (const tbl of ev.tables) {
              writersByTable.delete(tbl);
            }
          }
          continue;
        }

        if (ev.operation === "write") {
          for (const tbl of ev.tables) {
            if (tbl === "*") {
              wildcardWriters.add(ev);
            } else {
              let set = writersByTable.get(tbl);
              if (!set) {
                set = new Set();
                writersByTable.set(tbl, set);
              }
              set.add(ev);
            }
          }
        } else if (ev.operation === "read" && ev.testId) {
          const mt = working.get(ev.testId);
          if (!mt) continue;
          const matchedWriters = new Set<DbTimelineEvent>(wildcardWriters);
          if (ev.tables.has("*")) {
            for (const writerSet of writersByTable.values()) {
              for (const w of writerSet) matchedWriters.add(w);
            }
          } else {
            for (const tbl of ev.tables) {
              const writerSet = writersByTable.get(tbl);
              if (writerSet) {
                for (const w of writerSet) matchedWriters.add(w);
              }
            }
          }
          for (const writeEv of matchedWriters) {
            applyWriteToReader(writeEv, mt);
          }
        }
      }
    } else {
      // Multiworker DB closure: honor verified reset barriers strictly separating write and read
      const writes = events.filter((e) => e.operation === "write");
      const reads = events.filter((e) => e.operation === "read" && e.testId !== undefined);
      const resets = events.filter((e) => e.operation === "reset");

      for (const readEv of reads) {
        if (!readEv.testId) continue;
        const readerMt = working.get(readEv.testId);
        if (!readerMt) continue;
        const rTime = readEv.startMs ?? readEv.endMs;

        for (const writeEv of writes) {
          if (writeEv.testId !== undefined && writeEv.testId === readEv.testId) continue;
          const overlap = overlappingTables(writeEv.tables, readEv.tables);
          if (overlap.size === 0) continue;

          const wTime = writeEv.endMs ?? writeEv.startMs;
          let blockedByReset = false;
          if (wTime !== undefined && rTime !== undefined) {
            for (const resetEv of resets) {
              const bTime = resetEv.endMs ?? resetEv.startMs;
              if (bTime === undefined) continue;
              if (wTime <= bTime && bTime <= rTime && resetCoversOverlap(resetEv.tables, overlap)) {
                blockedByReset = true;
                break;
              }
            }
          }
          if (blockedByReset) continue;

          applyWriteToReader(writeEv, readerMt);
        }
      }
    }
  }

  // 9. Global fixed-point causal propagation across all channels (BrowserContext + all DBs)
  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of causalEdges) {
      if (edge.from === edge.to) continue;
      const src = working.get(edge.from);
      const dst = working.get(edge.to);
      if (src && dst && propagateCausalDeps(dst, src)) {
        changed = true;
      }
    }
  }

  return testOrder.map((tid) => {
    const mt = working.get(tid);
    if (!mt) {
      throw new Error(`Missing test record during merge: ${tid}`);
    }
    const dbReads = [...mt.dbReads].sort();
    const dbWrites = [...mt.dbWrites].sort();
    const mutates = [...mt.mutates].sort();
    return {
      id: mt.id,
      file: mt.file,
      name: mt.name,
      durationMs: mt.durationMs,
      modules: [...mt.modules].sort(),
      functions: [...mt.functions].sort(),
      assets: [...mt.assets].sort(),
      envKeys: [...mt.envKeys].sort(),
      dirReads: [...mt.dirReads].sort(),
      ...(dbReads.length > 0 ? { dbReads } : {}),
      ...(dbWrites.length > 0 ? { dbWrites } : {}),
      ...(mutates.length > 0 ? { mutates } : {}),
      unskippable: mt.unskippable,
      ...(mt.unskippable && mt.unskippableReason !== undefined
        ? { unskippableReason: mt.unskippableReason }
        : {}),
      ...(mt.skipped ? { skipped: true } : {}),
    };
  });
}
