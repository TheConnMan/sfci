import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  FakeSourceMapResolver,
  type ResolveSourceMapRequest,
  type SourceMapResolution,
  UNMAPPED_SYMBOL,
  VlqSourceMapResolver,
} from "../../src/adapters/e2e/sourcemap-resolver.ts";

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function encodeVlq(value: number): string {
  let n = (Math.abs(value) << 1) | (value < 0 ? 1 : 0);
  let out = "";
  do {
    let digit = n & 31;
    n >>>= 5;
    if (n > 0) digit |= 32;
    out += B64[digit] ?? "";
  } while (n > 0);
  return out;
}

interface SegSpec {
  genCol: number;
  src?: number | undefined;
  origLine?: number | undefined;
  origCol?: number | undefined;
  nameIdx?: number | undefined;
}

function buildMappings(lines: SegSpec[][]): string {
  let prevSrc = 0;
  let prevOrigLine = 0;
  let prevOrigCol = 0;
  let prevName = 0;
  return lines
    .map((segments) => {
      let prevGenCol = 0;
      return segments
        .map((seg) => {
          let encoded = encodeVlq(seg.genCol - prevGenCol);
          prevGenCol = seg.genCol;
          if (seg.src !== undefined) {
            encoded += encodeVlq(seg.src - prevSrc);
            prevSrc = seg.src;
            encoded += encodeVlq((seg.origLine ?? 0) - prevOrigLine);
            prevOrigLine = seg.origLine ?? 0;
            encoded += encodeVlq((seg.origCol ?? 0) - prevOrigCol);
            prevOrigCol = seg.origCol ?? 0;
            if (seg.nameIdx !== undefined) {
              encoded += encodeVlq(seg.nameIdx - prevName);
              prevName = seg.nameIdx;
            }
          }
          return encoded;
        })
        .join(",");
    })
    .join(";");
}

function posOf(code: string, needle: string): { line: number; col: number } {
  const idx = code.indexOf(needle);
  assert.ok(idx >= 0, `needle not found: ${needle}`);
  const before = code.slice(0, idx).split("\n");
  const last = before[before.length - 1];
  assert.ok(last !== undefined);
  return { line: before.length - 1, col: last.length };
}

function genColOf(lineText: string, needle: string): number {
  const idx = lineText.indexOf(needle);
  assert.ok(idx >= 0, `generated needle not found: ${needle}`);
  return idx;
}

const CONSTANTS_CODE = "export const LIMIT = 42;\nexport const GREETING = 'hi';\n";
const CALC_CODE =
  "export const K = 2;\n" +
  "export function add(a: number, b: number): number { return a + b; }\n" +
  "export const mul = (a: number, b: number): number => a * b;\n" +
  "export function unusedFn(): number { return 7; }\n";
const WIDGET_CODE =
  "export class Widget {\n" +
  "  count = 1;\n" +
  "  constructor() { this.count = 2; }\n" +
  "  render(): string { return 'w' + this.count; }\n" +
  "}\n" +
  "export default () => 99;\n";
const CONFIG_CODE = "export class Config {\n  retries = 3;\n}\n";

interface TestRepo {
  dir: string;
  cleanup: () => void;
}

function makeRepo(): TestRepo {
  const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "sfci-sourcemap-contract-"));
  NodeFS.mkdirSync(NodePath.join(dir, "src"), { recursive: true });
  NodeFS.mkdirSync(NodePath.join(dir, "dist"), { recursive: true });
  NodeFS.writeFileSync(NodePath.join(dir, "src/constants.ts"), CONSTANTS_CODE);
  NodeFS.writeFileSync(NodePath.join(dir, "src/calc.ts"), CALC_CODE);
  NodeFS.writeFileSync(NodePath.join(dir, "src/widget.ts"), WIDGET_CODE);
  NodeFS.writeFileSync(NodePath.join(dir, "src/config.ts"), CONFIG_CODE);
  return { dir, cleanup: () => NodeFS.rmSync(dir, { recursive: true, force: true }) };
}

function sha256(text: string): string {
  return NodeCrypto.createHash("sha256").update(text, "utf-8").digest("hex");
}

interface UnminifiedFixture {
  bundleCode: string;
  mapText: string;
  ranges: Array<{ startOffset: number; endOffset: number; functionName?: string }>;
}

function unminifiedFixture(): UnminifiedFixture {
  const lines = [
    "const LIMIT = 42;",
    "function add(a, b) { return a + b; }",
    "const mul = (a, b) => a * b;",
    "class Widget { constructor() { this.count = 2; } render() { return 'w' + this.count; } }",
    "module.exports = () => 99;",
    "class Config { constructor() { this.retries = 3; } }",
  ];
  const addPos = posOf(CALC_CODE, "return a + b");
  const mulPos = posOf(CALC_CODE, "a * b");
  const ctorPos = posOf(WIDGET_CODE, "this.count = 2");
  const renderPos = posOf(WIDGET_CODE, "return 'w'");
  const defaultPos = posOf(WIDGET_CODE, "() => 99");
  const retriesPos = posOf(CONFIG_CODE, "retries = 3");
  const line = (i: number): string => {
    const text = lines[i];
    assert.ok(text !== undefined);
    return text;
  };
  const mappings = buildMappings([
    [{ genCol: 0, src: 0, origLine: 0, origCol: 0 }],
    [
      {
        genCol: genColOf(line(1), "return a + b"),
        src: 1,
        origLine: addPos.line,
        origCol: addPos.col,
      },
    ],
    [{ genCol: genColOf(line(2), "a * b"), src: 1, origLine: mulPos.line, origCol: mulPos.col }],
    [
      {
        genCol: genColOf(line(3), "this.count = 2"),
        src: 2,
        origLine: ctorPos.line,
        origCol: ctorPos.col,
      },
      {
        genCol: genColOf(line(3), "return 'w'"),
        src: 2,
        origLine: renderPos.line,
        origCol: renderPos.col,
      },
    ],
    [
      {
        genCol: genColOf(line(4), "() => 99"),
        src: 2,
        origLine: defaultPos.line,
        origCol: defaultPos.col,
      },
    ],
    [
      {
        genCol: genColOf(line(5), "this.retries = 3"),
        src: 3,
        origLine: retriesPos.line,
        origCol: retriesPos.col,
      },
    ],
  ]);
  const mapText = JSON.stringify({
    version: 3,
    sources: ["../src/constants.ts", "../src/calc.ts", "../src/widget.ts", "../src/config.ts"],
    names: [],
    mappings,
  });
  const bundleCode = `${lines.join("\n")}\n`;
  const range = (needle: string, length: number, functionName?: string) => {
    const startOffset = bundleCode.indexOf(needle);
    assert.ok(startOffset >= 0, needle);
    return functionName === undefined
      ? { startOffset, endOffset: startOffset + length }
      : { startOffset, endOffset: startOffset + length, functionName };
  };
  return {
    bundleCode,
    mapText,
    ranges: [
      range("return a + b", "return a + b;".length),
      range("a * b", 5),
      range("this.count = 2", "this.count = 2;".length),
      range("return 'w'", "return 'w' + this.count;".length),
      range("() => 99", "() => 99;".length),
      range("this.retries = 3", "this.retries = 3;".length, "<instance_members_initializer>"),
    ],
  };
}

const EXPECTED_MODULES = ["src/calc.ts", "src/config.ts", "src/constants.ts", "src/widget.ts"];
const EXPECTED_FUNCTIONS = [
  "src/calc.ts::add",
  "src/calc.ts::mul",
  "src/widget.ts::Widget.constructor",
  "src/widget.ts::Widget.render",
  "src/widget.ts::default",
];

describe("SourceMapResolverPort contract: VlqSourceMapResolver", () => {
  it("emits <module> edges for every sources[] file and exact symbols for executed ranges", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode: fixture.bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: fixture.mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: fixture.ranges,
      });
      assert.deepEqual(res.modules, [...EXPECTED_MODULES].sort());
      assert.deepEqual(res.functions, [...EXPECTED_FUNCTIONS].sort());
      assert.equal(res.missingSourcemap, false);
      // The inlined constant source and the initializer-only class file are
      // covered by module edges even though no function edge is emitted.
      assert.ok(!res.functions.some((f) => f.startsWith("src/config.ts::")));
      assert.ok(!res.functions.some((f) => f.startsWith("src/constants.ts::")));
    } finally {
      repo.cleanup();
    }
  });

  it("loads an external .js.map through sourceMappingURL relative to the bundle", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js.map"), fixture.mapText);
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "dist/app.js"),
        `${fixture.bundleCode}//# sourceMappingURL=app.js.map\n`,
      );
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode: NodeFS.readFileSync(NodePath.join(repo.dir, "dist/app.js"), "utf-8"),
        bundlePath: "dist/app.js",
        executedRanges: fixture.ranges,
      });
      assert.deepEqual(res.modules, [...EXPECTED_MODULES].sort());
      assert.ok(res.functions.includes("src/calc.ts::add"));
      assert.equal(res.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("decodes an inline base64 map and unmangles minified executed ranges", () => {
    const repo = makeRepo();
    try {
      const bundleLine = "function a(x){return x+2}const b=(x,y)=>x*y;const LIMIT=42;";
      const addPos = posOf(CALC_CODE, "return a + b");
      const mulPos = posOf(CALC_CODE, "a * b");
      const mappings = buildMappings([
        [
          {
            genCol: genColOf(bundleLine, "return x+2"),
            src: 0,
            origLine: addPos.line,
            origCol: addPos.col,
            nameIdx: 0,
          },
          {
            genCol: genColOf(bundleLine, "x*y"),
            src: 0,
            origLine: mulPos.line,
            origCol: mulPos.col,
            nameIdx: 1,
          },
        ],
      ]);
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/calc.ts", "../src/constants.ts"],
        names: ["add", "mul"],
        mappings,
      });
      const bundleCode =
        `${bundleLine}\n//# sourceMappingURL=data:application/json;base64,` +
        `${Buffer.from(mapText, "utf-8").toString("base64")}\n`;
      const startA = bundleCode.indexOf("return x+2");
      const startB = bundleCode.indexOf("x*y");
      assert.ok(startA >= 0 && startB >= 0);
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.min.js",
        executedRanges: [
          { startOffset: startA, endOffset: startA + "return x+2}".length },
          { startOffset: startB, endOffset: startB + 3 },
        ],
      });
      assert.deepEqual(res.modules, ["src/calc.ts", "src/constants.ts"]);
      assert.deepEqual(res.functions, ["src/calc.ts::add", "src/calc.ts::mul"]);
      assert.equal(res.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("fails open with missing-sourcemap when a bundle has sourcemap disabled", () => {
    const repo = makeRepo();
    try {
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode: "function a(){return 1}\n",
        bundlePath: "dist/app.js",
        executedRanges: [{ startOffset: 0, endOffset: 10 }],
      });
      assert.equal(res.missingSourcemap, true);
      assert.deepEqual(res.modules, []);
      assert.deepEqual(res.functions, []);
    } finally {
      repo.cleanup();
    }
  });

  it("drops unproven manifest-shaped metadata instead of guessing inputs", () => {
    const repo = makeRepo();
    try {
      const resolver = new VlqSourceMapResolver(repo.dir);
      const manifestShaped = JSON.stringify({
        "src/calc.ts": { file: "assets/calc-abc123.js" },
        "src/constants.ts": { file: "assets/constants-def456.js" },
      });
      const res = resolver.resolve({
        bundleCode: "function a(){return 1}\n",
        bundlePath: "dist/app.js",
        metafileText: manifestShaped,
      });
      assert.equal(res.missingSourcemap, true);
      assert.deepEqual(res.modules, []);
    } finally {
      repo.cleanup();
    }
  });

  it("fails open on corrupt VLQ mappings and on unmappable executed ranges", () => {
    const repo = makeRepo();
    try {
      const resolver = new VlqSourceMapResolver(repo.dir);
      const corrupt = resolver.resolve({
        bundleCode: "x();\n",
        bundlePath: "dist/app.js",
        sourceMapText: JSON.stringify({
          version: 3,
          sources: ["../src/calc.ts"],
          names: [],
          mappings: "!!!",
        }),
        sourceMapPath: "dist/app.js.map",
      });
      assert.equal(corrupt.missingSourcemap, true);

      const fixture = unminifiedFixture();
      const unmappable = resolver.resolve({
        bundleCode: fixture.bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: fixture.mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [
          {
            startOffset: fixture.bundleCode.length + 500,
            endOffset: fixture.bundleCode.length + 510,
          },
        ],
      });
      assert.equal(unmappable.missingSourcemap, true);
      assert.deepEqual(unmappable.modules, [...EXPECTED_MODULES].sort());
    } finally {
      repo.cleanup();
    }
  });

  it("excludes non-repository sources and fails open per file for unreadable originals", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "x();\ny();\n";
      const mappings = buildMappings([
        [{ genCol: 0, src: 0, origLine: 0, origCol: 0 }],
        [{ genCol: 0, src: 3, origLine: 0, origCol: 0 }],
      ]);
      const mapText = JSON.stringify({
        version: 3,
        sources: [
          "../src/ghost.ts",
          "../../outside.ts",
          "../node_modules/lib/index.js",
          "../src/calc.ts",
        ],
        names: [],
        mappings,
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: 3 },
          { startOffset: bundleCode.indexOf("y();"), endOffset: bundleCode.indexOf("y();") + 3 },
        ],
      });
      assert.deepEqual(res.modules, ["src/calc.ts", "src/ghost.ts"]);
      assert.deepEqual(res.functions, [`src/ghost.ts::${UNMAPPED_SYMBOL}`]);
      assert.equal(res.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("accepts a byte-bound esbuild metafile and emits every chunk input", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "function a(){return 42}\n";
      const metafileText = JSON.stringify({
        inputs: { "src/calc.ts": { bytes: 100 } },
        outputs: {
          "dist/app.js": {
            bytes: Buffer.byteLength(bundleCode, "utf-8"),
            inputs: {
              "src/calc.ts": { bytesInOutput: 20 },
              "src/constants.ts": { bytesInOutput: 10 },
            },
          },
          "dist/other.js": { bytes: 9999, inputs: { "src/widget.ts": { bytesInOutput: 5 } } },
        },
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const bound = resolver.resolve({ bundleCode, bundlePath: "dist/app.js", metafileText });
      assert.deepEqual(bound.modules, ["src/calc.ts", "src/constants.ts"]);
      assert.deepEqual(bound.functions, [
        `src/calc.ts::${UNMAPPED_SYMBOL}`,
        `src/constants.ts::${UNMAPPED_SYMBOL}`,
      ]);
      assert.equal(bound.missingSourcemap, false);

      const wrongBytes = resolver.resolve({
        bundleCode: `${bundleCode} `,
        bundlePath: "dist/app.js",
        metafileText,
      });
      assert.equal(wrongBytes.missingSourcemap, true);
      assert.deepEqual(wrongBytes.modules, []);

      const wrongName = resolver.resolve({ bundleCode, bundlePath: "dist/nope.js", metafileText });
      assert.equal(wrongName.missingSourcemap, true);
    } finally {
      repo.cleanup();
    }
  });

  it("accepts a Vite moduleGraph bound by the served chunk hash for the exact URL", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "export const x = 1;\n";
      const hash = sha256(bundleCode);
      const resolver = new VlqSourceMapResolver(repo.dir);
      const objectForm = resolver.resolve({
        bundleCode,
        bundlePath: "src/main.ts",
        moduleGraphText: JSON.stringify({
          "/src/main.ts": { servedSha256: hash, imports: ["/src/calc.ts", "src/constants.ts"] },
          "/src/other.ts": { servedSha256: "0".repeat(64), imports: ["src/widget.ts"] },
        }),
        servedUrl: "/src/main.ts",
      });
      assert.deepEqual(objectForm.modules, ["src/calc.ts", "src/constants.ts"]);
      assert.equal(objectForm.missingSourcemap, false);

      const arrayForm = resolver.resolve({
        bundleCode,
        moduleGraphText: JSON.stringify({
          modules: [{ url: "/src/main.ts", servedSha256: hash, imports: ["src/widget.ts"] }],
        }),
        servedUrl: "/src/main.ts",
      });
      assert.deepEqual(arrayForm.modules, ["src/widget.ts"]);

      const wrongHash = resolver.resolve({
        bundleCode,
        moduleGraphText: JSON.stringify({
          "/src/main.ts": { servedSha256: "f".repeat(64), imports: ["src/calc.ts"] },
        }),
        servedUrl: "/src/main.ts",
      });
      assert.equal(wrongHash.missingSourcemap, true);
      assert.deepEqual(wrongHash.modules, []);
    } finally {
      repo.cleanup();
    }
  });
});

describe("SourceMapResolverPort contract: FakeSourceMapResolver", () => {
  it("returns deep copies of canned resolutions and records calls", () => {
    const canned: SourceMapResolution = {
      modules: ["src/calc.ts"],
      functions: ["src/calc.ts::add"],
      missingSourcemap: false,
      diagnostics: [],
    };
    const fake = new FakeSourceMapResolver(canned);
    const req: ResolveSourceMapRequest = { bundleCode: "x", bundlePath: "dist/app.js" };
    const first = fake.resolve(req);
    first.modules.push("src/mutated.ts");
    const second = fake.resolve(req);
    assert.deepEqual(second.modules, ["src/calc.ts"]);
    assert.equal(fake.calls.length, 2);
    assert.equal(fake.calls[0]?.bundlePath, "dist/app.js");
  });

  it("fails open for bundles without a canned resolution", () => {
    const fake = new FakeSourceMapResolver(
      new Map([
        [
          "dist/known.js",
          {
            modules: ["src/calc.ts"],
            functions: [],
            missingSourcemap: false,
            diagnostics: [],
          },
        ],
      ]),
    );
    assert.equal(
      fake.resolve({ bundleCode: "x", bundlePath: "dist/known.js" }).missingSourcemap,
      false,
    );
    const miss = fake.resolve({ bundleCode: "x", bundlePath: "dist/unknown.js" });
    assert.equal(miss.missingSourcemap, true);
    assert.deepEqual(miss.modules, []);
  });
});

describe("cli.ts resolve-sourcemap bridge", () => {
  it("resolves a bundle on disk through the VLQ resolver", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js.map"), fixture.mapText);
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "dist/app.js"),
        `${fixture.bundleCode}//# sourceMappingURL=app.js.map\n`,
      );
      const rangesPath = NodePath.join(repo.dir, "ranges.json");
      NodeFS.writeFileSync(rangesPath, JSON.stringify(fixture.ranges));
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [
          cliPath,
          "resolve-sourcemap",
          "--repo",
          repo.dir,
          "--bundle",
          NodePath.join(repo.dir, "dist/app.js"),
          "--ranges",
          rangesPath,
        ],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const payload: unknown = JSON.parse(run.stdout ?? "");
      assert.ok(isRecord(payload));
      assert.deepEqual(payload["modules"], [...EXPECTED_MODULES].sort());
      assert.deepEqual(payload["functions"], [...EXPECTED_FUNCTIONS].sort());
      assert.equal(payload["missingSourcemap"], false);
    } finally {
      repo.cleanup();
    }
  });

  it("exits 2 with usage when --bundle is missing", () => {
    const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
    const run = spawnSync(process.execPath, [cliPath, "resolve-sourcemap"], { encoding: "utf-8" });
    assert.equal(run.status, 2);
    assert.ok((run.stderr ?? "").includes("resolve-sourcemap"));
  });
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
