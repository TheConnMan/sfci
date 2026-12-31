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
  workerId: string;
  order: number;
  seq: number;
  startMs: number | undefined;
  endMs: number | undefined;
  operation: "read" | "write" | "reset";
  tables: Set<string>;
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

function spanTouchesRepoOrState(span: SpanEdges & { mutatesState?: boolean | undefined }): boolean {
  return (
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

function spanMutatesState(span: SpanEdges & { mutatesState?: boolean | undefined }): boolean {
  return (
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

function tablesIntersect(writes: Set<string>, reads: Set<string>): boolean {
  if (writes.size === 0 || reads.size === 0) return false;
  if (writes.has("*") || reads.has("*")) return true;
  for (const t of writes) {
    if (reads.has(t)) return true;
  }
  return false;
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
      workerId: undefined,
      order: i,
      startedAtMs: undefined,
      endedAtMs: undefined,
    });
    testWindows.set(t.id, { start: undefined, end: undefined });
  }

  const tokenToTestId = new Map<string, string>();
  for (const [token, entry] of Object.entries(tokenMap)) {
    const meta: TestTokenMeta = typeof entry === "string" ? { testId: entry } : entry;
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
  const knownServerIds = new Set<string>();

  for (const span of spans) {
    switch (span.kind) {
      case "server_boot":
        bootSpans.push(span);
        knownServerIds.add(span.serverId);
        if (span.host !== undefined && span.port !== undefined) {
          endpointToServerId.set(normalizeEndpointKey(span.host, span.port), span.serverId);
        }
        if (span.endpoints) {
          for (const ep of span.endpoints) {
            endpointToServerId.set(normalizeEndpointKey(ep.host, ep.port), span.serverId);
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
          const epKey = normalizeEndpointKey(span.host, span.port);
          if (!endpointToServerId.has(epKey)) {
            endpointToServerId.set(epKey, span.serverId);
          }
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

  // 1. Suite setup / globalSetup / setup-project closure + storageState assets
  for (const setup of suiteSetupSpans) {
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
  const reqIdToTestId = new Map<string, string>();

  for (const sr of requestSpans) {
    if (sr.reqId) {
      const list = serverReqByReqId.get(sr.reqId);
      if (list) list.push(sr);
      else serverReqByReqId.set(sr.reqId, [sr]);
    }
  }

  // 2. Per-request completeness via X-SFCI-Req-Id
  const matchedServerSpans = new Set<ServerRequestSpan>();
  for (const cr of clientRequests) {
    const testId = tokenToTestId.get(cr.testToken);
    if (!testId) continue;
    const mt = working.get(testId);
    if (!mt) continue;

    reqIdToTestId.set(cr.reqId, testId);
    const win = testWindows.get(testId);
    if (win) extendWindow(win, cr.startedAtMs, cr.endedAtMs);

    const epKey = normalizeEndpointKey(cr.host, cr.port);
    const knownServerId = cr.serverId ?? endpointToServerId.get(epKey);
    if (knownServerId) {
      linkTestToServer(testId, knownServerId);
    }

    const matches = serverReqByReqId.get(cr.reqId);
    if (!matches || matches.length === 0) {
      const isInstrumented = knownServerId !== undefined && knownServerIds.has(knownServerId);
      markUnskippable(mt, isInstrumented ? "incomplete-server-trace" : "uninstrumented-server");
      continue;
    }

    let allCompleted = cr.finished !== false;
    for (const sr of matches) {
      matchedServerSpans.add(sr);
      linkTestToServer(testId, sr.serverId);
      mergeSpanEdges(mt, sr);
      if (win) extendWindow(win, sr.startedAtMs, sr.endedAtMs);
      if (!sr.completed) {
        allCompleted = false;
      }
      if (sr.testToken && sr.testToken !== cr.testToken) {
        allCompleted = false;
        const otherTestId = tokenToTestId.get(sr.testToken);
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

  // Also merge any tokenized server_request spans not already matched via clientRequests
  for (const sr of requestSpans) {
    if (matchedServerSpans.has(sr)) continue;
    if (!sr.testToken) continue;
    const testId = tokenToTestId.get(sr.testToken);
    if (!testId) continue;
    const mt = working.get(testId);
    if (!mt) continue;
    linkTestToServer(testId, sr.serverId);
    mergeSpanEdges(mt, sr);
    const win = testWindows.get(testId);
    if (win) extendWindow(win, sr.startedAtMs, sr.endedAtMs);
    if (sr.reqId) reqIdToTestId.set(sr.reqId, testId);
    if (!sr.completed) {
      markUnskippable(mt, "incomplete-server-trace");
    }
  }

  // 3. Merge __server_boot__ into every test contacting that server
  for (const boot of bootSpans) {
    const contacted = serverTests.get(boot.serverId);
    if (!contacted) continue;
    for (const tid of contacted) {
      const mt = working.get(tid);
      if (mt) mergeSpanEdges(mt, boot);
    }
  }

  // 4. Tokenless post-boot server requests touching repo code or mutating state
  for (const sr of requestSpans) {
    if (sr.testToken && sr.testToken.length > 0) continue;
    if (matchedServerSpans.has(sr)) continue;
    if (!spanTouchesRepoOrState(sr)) continue;

    const mutates = spanMutatesState(sr);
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

  // 6. Shared Page / BrowserContext mutation propagation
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

    const priorMutators: MutableTest[] = [];
    for (const { span } of entries) {
      const testId = tokenToTestId.get(span.testToken);
      const mt = testId ? working.get(testId) : undefined;
      if (mt) {
        mergeSpanEdges(mt, span);
        addAll(mt.assets, span.storageStateAssets);
        for (const prev of priorMutators) {
          if (prev.id !== mt.id) {
            propagateCausalDeps(mt, prev);
          }
        }
        const didMutate =
          span.mutatesState === true || (span.mutates?.length ?? 0) > 0 || mt.mutates.size > 0;
        if (didMutate) {
          priorMutators.push(mt);
        }
      }
      if (span.closedAfter === true) {
        priorMutators.length = 0;
      }
    }
  }

  // 7. Hooked DB driver vs raw external socket taint release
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
    for (const sock of group) {
      if (sock.hookedDbDriver) continue;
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

  // 8. DB table R/W causal closure per dbInstanceId with reset barriers
  const eventsByDb = new Map<string, DbTimelineEvent[]>();
  const pushDbEvent = (dbInstanceId: string, ev: DbTimelineEvent): void => {
    const list = eventsByDb.get(dbInstanceId);
    if (list) list.push(ev);
    else eventsByDb.set(dbInstanceId, [ev]);
  };

  let eventSeq = 0;
  for (const ev of dbEventSpans) {
    const resolvedTestId =
      (ev.testToken ? tokenToTestId.get(ev.testToken) : undefined) ??
      (ev.reqId ? reqIdToTestId.get(ev.reqId) : undefined);
    const mt = resolvedTestId ? working.get(resolvedTestId) : undefined;
    const rawTables = ev.tables && ev.tables.length > 0 ? ev.tables : ["*"];
    const tableSet = new Set(rawTables);

    if (mt) {
      if (ev.operation === "read") {
        for (const tbl of tableSet) mt.dbReads.add(`${ev.dbInstanceId}::${tbl}`);
      } else if (ev.operation === "write") {
        for (const tbl of tableSet) mt.dbWrites.add(`${ev.dbInstanceId}::${tbl}`);
      }
    }

    pushDbEvent(ev.dbInstanceId, {
      testId: resolvedTestId,
      workerId: ev.workerId ?? mt?.workerId ?? "default",
      order: ev.order ?? mt?.order ?? eventSeq,
      seq: eventSeq++,
      startMs: ev.startedAtMs ?? mt?.startedAtMs,
      endMs: ev.completedAtMs ?? ev.endedAtMs ?? mt?.endedAtMs,
      operation: ev.operation,
      tables: tableSet,
    });
  }

  // Also include pre-existing dbReads / dbWrites recorded directly on TestRecords
  for (const tid of testOrder) {
    const mt = working.get(tid);
    if (!mt) continue;
    const writesByDb = new Map<string, Set<string>>();
    const readsByDb = new Map<string, Set<string>>();
    for (const ref of mt.dbWrites) {
      const parsed = parseDbTableRef(ref);
      if (!parsed) continue;
      let set = writesByDb.get(parsed.dbInstanceId);
      if (!set) {
        set = new Set();
        writesByDb.set(parsed.dbInstanceId, set);
      }
      set.add(parsed.table);
    }
    for (const ref of mt.dbReads) {
      const parsed = parseDbTableRef(ref);
      if (!parsed) continue;
      let set = readsByDb.get(parsed.dbInstanceId);
      if (!set) {
        set = new Set();
        readsByDb.set(parsed.dbInstanceId, set);
      }
      set.add(parsed.table);
    }

    const dbEventTestIds = new Set(
      dbEventSpans
        .map((e) =>
          e.testToken
            ? tokenToTestId.get(e.testToken)
            : e.reqId
              ? reqIdToTestId.get(e.reqId)
              : undefined,
        )
        .filter((x): x is string => x !== undefined),
    );
    if (dbEventTestIds.has(tid)) continue;

    for (const [dbId, tables] of readsByDb.entries()) {
      pushDbEvent(dbId, {
        testId: tid,
        workerId: mt.workerId ?? "default",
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
        workerId: mt.workerId ?? "default",
        order: mt.order,
        seq: eventSeq++,
        startMs: mt.startedAtMs,
        endMs: mt.endedAtMs,
        operation: "write",
        tables,
      });
    }
  }

  for (const events of eventsByDb.values()) {
    const distinctWorkers = new Set<string>();
    for (const ev of events) {
      if (ev.operation !== "reset") distinctWorkers.add(ev.workerId);
    }

    if (distinctWorkers.size <= 1) {
      // Sequential within a single worker: chronological order with clean reset barriers
      events.sort((a, b) => {
        const timeCmp = compareOptionalNumbers(a.endMs ?? a.startMs, b.endMs ?? b.startMs);
        if (timeCmp !== 0) return timeCmp;
        if (a.order !== b.order) return a.order - b.order;
        return a.seq - b.seq;
      });

      const writersByTable = new Map<string, Set<string>>();
      const wildcardWriters = new Set<string>();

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

        if (!ev.testId) continue;
        const mt = working.get(ev.testId);
        if (!mt) continue;

        if (ev.operation === "read") {
          const matchedWriters = new Set<string>(wildcardWriters);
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
          for (const writerId of matchedWriters) {
            if (writerId === mt.id) continue;
            const writerMt = working.get(writerId);
            if (writerMt) propagateCausalDeps(mt, writerMt);
          }
        } else if (ev.operation === "write") {
          for (const tbl of ev.tables) {
            if (tbl === "*") {
              wildcardWriters.add(mt.id);
            } else {
              let set = writersByTable.get(tbl);
              if (!set) {
                set = new Set();
                writersByTable.set(tbl, set);
              }
              set.add(mt.id);
            }
          }
        }
      }
    } else {
      // Concurrent workers on the same DB instance: mutual R/W closure to fixed point
      const writesByTest = new Map<string, Set<string>>();
      const readsByTest = new Map<string, Set<string>>();
      for (const ev of events) {
        if (!ev.testId || ev.operation === "reset") continue;
        const map = ev.operation === "write" ? writesByTest : readsByTest;
        let set = map.get(ev.testId);
        if (!set) {
          set = new Set();
          map.set(ev.testId, set);
        }
        addAll(set, ev.tables);
      }

      let changed = true;
      while (changed) {
        changed = false;
        for (const [readerId, readTables] of readsByTest.entries()) {
          const readerMt = working.get(readerId);
          if (!readerMt) continue;
          for (const [writerId, writeTables] of writesByTest.entries()) {
            if (writerId === readerId) continue;
            if (!tablesIntersect(writeTables, readTables)) continue;
            const writerMt = working.get(writerId);
            if (writerMt && propagateCausalDeps(readerMt, writerMt)) {
              changed = true;
            }
          }
        }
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
    };
  });
}
