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
      // "../../outside.ts" cannot be proven inside the repository, so the
      // resolution fails open even though repo edges were collected.
      assert.equal(res.missingSourcemap, true);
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
      assert.deepEqual(objectForm.modules, ["src/calc.ts", "src/constants.ts", "src/main.ts"]);
      assert.equal(objectForm.missingSourcemap, false);

      const arrayForm = resolver.resolve({
        bundleCode,
        moduleGraphText: JSON.stringify({
          modules: [{ url: "/src/main.ts", servedSha256: hash, imports: ["src/widget.ts"] }],
        }),
        servedUrl: "/src/main.ts",
      });
      assert.deepEqual(arrayForm.modules, ["src/main.ts", "src/widget.ts"]);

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

  it("walks interior VLQ segments so one range spanning two functions emits both", () => {
    const repo = makeRepo();
    try {
      const utilCode =
        "export function add(a: number, b: number): number { return a + b; }\n" +
        "export function sub(a: number, b: number): number { return a - b; }\n";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/util.ts"), utilCode);
      const bundleCode = "function add(a,b){return a+b};function sub(a,b){return a-b};";
      const addPos = posOf(utilCode, "return a + b");
      const subPos = posOf(utilCode, "return a - b");
      const mappings = buildMappings([
        [
          {
            genCol: genColOf(bundleCode, "return a+b"),
            src: 0,
            origLine: addPos.line,
            origCol: addPos.col,
          },
          {
            genCol: genColOf(bundleCode, "return a-b"),
            src: 0,
            origLine: subPos.line,
            origCol: subPos.col,
          },
        ],
      ]);
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/util.ts"],
        names: [],
        mappings,
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const spanning = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ startOffset: 0, endOffset: 59 }],
      });
      assert.deepEqual(spanning.modules, ["src/util.ts"]);
      assert.deepEqual(spanning.functions, ["src/util.ts::add", "src/util.ts::sub"]);
      assert.equal(spanning.missingSourcemap, false);

      // Exclusive end at the next function's segment attributes only the first.
      const firstStart = bundleCode.indexOf("return a+b");
      const secondStart = bundleCode.indexOf("return a-b");
      assert.ok(firstStart >= 0 && secondStart > firstStart);
      const firstOnly = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ startOffset: 0, endOffset: secondStart }],
      });
      assert.deepEqual(firstOnly.functions, ["src/util.ts::add"]);
      assert.equal(firstOnly.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("does not force missing-sourcemap for IIFE wrapper or node_modules ranges", () => {
    const repo = makeRepo();
    try {
      const wrapperBundle = "(() => { function add(a,b){return a+b} return add(1,2); })();\n";
      const addPos = posOf(CALC_CODE, "return a + b");
      const wrapperMap = JSON.stringify({
        version: 3,
        sources: ["../src/calc.ts"],
        names: [],
        mappings: buildMappings([
          [
            {
              genCol: genColOf(wrapperBundle, "return a+b"),
              src: 0,
              origLine: addPos.line,
              origCol: addPos.col,
            },
          ],
        ]),
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const addStart = wrapperBundle.indexOf("return a+b");
      assert.ok(addStart >= 0);
      const wrapped = resolver.resolve({
        bundleCode: wrapperBundle,
        bundlePath: "dist/app.js",
        sourceMapText: wrapperMap,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: wrapperBundle.length },
          { startOffset: addStart, endOffset: addStart + "return a+b".length },
        ],
      });
      assert.equal(wrapped.missingSourcemap, false);
      assert.deepEqual(wrapped.functions, ["src/calc.ts::add"]);

      const depBundle = "dep();add(1,2);\n";
      const depMap = JSON.stringify({
        version: 3,
        sources: ["../node_modules/dep/index.js", "../src/calc.ts"],
        names: [],
        mappings: buildMappings([
          [
            { genCol: 0, src: 0, origLine: 0, origCol: 0 },
            {
              genCol: genColOf(depBundle, "add(1,2)"),
              src: 1,
              origLine: addPos.line,
              origCol: addPos.col,
            },
          ],
        ]),
      });
      const withDep = resolver.resolve({
        bundleCode: depBundle,
        bundlePath: "dist/app.js",
        sourceMapText: depMap,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: 5 },
          {
            startOffset: depBundle.indexOf("add(1,2)"),
            endOffset: depBundle.indexOf("add(1,2)") + "add(1,2)".length,
          },
        ],
      });
      assert.equal(withDep.missingSourcemap, false);
      assert.deepEqual(withDep.modules, ["src/calc.ts"]);
      assert.deepEqual(withDep.functions, ["src/calc.ts::add"]);
    } finally {
      repo.cleanup();
    }
  });

  it("honors tsc sourceRoot and leading-slash or spaced source paths", () => {
    const repo = makeRepo();
    try {
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/my file.ts"), "export const Z = 1;\n");
      const bundleCode = "z();\n";
      const mappings = buildMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]);
      const resolver = new VlqSourceMapResolver(repo.dir);
      const rooted = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: JSON.stringify({
          version: 3,
          sourceRoot: "../src/",
          sources: ["calc.ts"],
          names: [],
          mappings,
        }),
        sourceMapPath: "dist/app.js.map",
      });
      assert.deepEqual(rooted.modules, ["src/calc.ts"]);
      assert.equal(rooted.missingSourcemap, false);

      const leadingSlash = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: JSON.stringify({
          version: 3,
          sources: ["/src/b.ts", "../src/my file.ts"],
          names: [],
          mappings: buildMappings([[{ genCol: 0, src: 1, origLine: 0, origCol: 0 }]]),
        }),
        sourceMapPath: "dist/app.js.map",
      });
      assert.deepEqual(leadingSlash.modules, ["src/b.ts", "src/my file.ts"]);
      assert.equal(leadingSlash.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("binds metafiles by exact relative output path and fails open when ambiguous", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "x".repeat(24);
      const metafileText = JSON.stringify({
        outputs: {
          "dist/a/index.js": { bytes: 24, inputs: { "src/wrong.ts": {} } },
          "dist/b/index.js": { bytes: 24, inputs: { "src/app.ts": {} } },
        },
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const exact = resolver.resolve({
        bundleCode,
        bundlePath: "dist/b/index.js",
        metafileText,
      });
      assert.deepEqual(exact.modules, ["src/app.ts"]);
      assert.equal(exact.missingSourcemap, false);

      const absolute = resolver.resolve({
        bundleCode,
        bundlePath: NodePath.join(repo.dir, "dist/b/index.js"),
        metafileText,
      });
      assert.deepEqual(absolute.modules, ["src/app.ts"]);

      const ambiguousText = JSON.stringify({
        outputs: {
          "dist/public/index.js": { bytes: 24, inputs: { "src/public.ts": {} } },
          "dist/admin/index.js": { bytes: 24, inputs: { "src/admin.ts": {} } },
        },
      });
      const outsideBundle = resolver.resolve({
        bundleCode,
        bundlePath: "/outside/repo/dist/admin/index.js",
        metafileText: ambiguousText,
      });
      assert.equal(outsideBundle.missingSourcemap, true);
      assert.deepEqual(outsideBundle.modules, []);
    } finally {
      repo.cleanup();
    }
  });

  it("fails open for empty metafile inputs, escaping inputs, and malformed moduleGraph imports", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "function a(){return 1}\n";
      const resolver = new VlqSourceMapResolver(repo.dir);
      const emptyInputs = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        metafileText: JSON.stringify({
          outputs: {
            "dist/app.js": { bytes: Buffer.byteLength(bundleCode, "utf-8"), inputs: {} },
          },
        }),
      });
      assert.equal(emptyInputs.missingSourcemap, true);

      const escaping = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        metafileText: JSON.stringify({
          outputs: {
            "dist/app.js": {
              bytes: Buffer.byteLength(bundleCode, "utf-8"),
              inputs: { "../packages/shared/x.ts": {}, "src/calc.ts": {} },
            },
          },
        }),
      });
      assert.equal(escaping.missingSourcemap, true);
      assert.deepEqual(escaping.modules, ["src/calc.ts"]);

      const hash = sha256(bundleCode);
      const missingImports = resolver.resolve({
        bundleCode,
        moduleGraphText: JSON.stringify({
          "/src/app.ts": { servedSha256: hash },
        }),
        servedUrl: "/src/app.ts",
      });
      assert.equal(missingImports.missingSourcemap, true);
      assert.deepEqual(missingImports.modules, []);

      const emptyImports = resolver.resolve({
        bundleCode,
        moduleGraphText: JSON.stringify({
          "/src/app.ts": { servedSha256: hash, imports: [] },
        }),
        servedUrl: "/src/app.ts",
      });
      assert.deepEqual(emptyImports.modules, ["src/app.ts"]);
      assert.equal(emptyImports.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("pins segments that point at the export keyword and fails open when unpinnable", () => {
    const repo = makeRepo();
    try {
      const utilCode =
        "export function add(a: number, b: number) { return a + b; }\n" +
        "export function other() { return 2; }\n";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/util.ts"), utilCode);
      const bundleCode = "function a(n,r){return n+r}function o(){return 2}";
      const mappings = buildMappings([
        [
          { genCol: 0, src: 0, origLine: 0, origCol: 0 },
          { genCol: 27, src: 0, origLine: 1, origCol: 0 },
        ],
      ]);
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/util.ts"],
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
          { startOffset: 0, endOffset: 27, functionName: "a" },
          { startOffset: 27, endOffset: bundleCode.length, functionName: "o" },
        ],
      });
      assert.deepEqual(res.modules, ["src/util.ts"]);
      assert.deepEqual(res.functions, ["src/util.ts::add", "src/util.ts::other"]);
      assert.equal(res.missingSourcemap, false);

      // A named range whose only segment points at a declaration with no
      // pinnable symbol on its line fails open per file with the sentinel.
      const constMap = JSON.stringify({
        version: 3,
        sources: ["../src/constants.ts"],
        names: [],
        mappings: buildMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
      });
      const unpinnable = resolver.resolve({
        bundleCode: "function a(){return 42}",
        bundlePath: "dist/app.js",
        sourceMapText: constMap,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ startOffset: 0, endOffset: 10, functionName: "a" }],
      });
      assert.deepEqual(unpinnable.functions, [`src/constants.ts::${UNMAPPED_SYMBOL}`]);
    } finally {
      repo.cleanup();
    }
  });

  it("refuses a same-length tampered bundle whose hash differs from the metafile", () => {
    const repo = makeRepo();
    try {
      const genuine = "console.log(42);\n";
      const tampered = "console.log(43);\n";
      assert.equal(Buffer.byteLength(tampered, "utf-8"), 17);
      const genuineHash = sha256(genuine);
      const metafileText = JSON.stringify({
        outputs: {
          "dist/app.js": {
            bytes: 17,
            sha256: genuineHash,
            inputs: { "src/app.ts": { bytesInOutput: 17 } },
          },
        },
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const byServedHash = resolver.resolve({
        bundleCode: tampered,
        bundlePath: "dist/app.js",
        metafileText,
        servedSha256: genuineHash,
      });
      assert.equal(byServedHash.missingSourcemap, true);
      assert.deepEqual(byServedHash.modules, []);

      const byEntryHash = resolver.resolve({
        bundleCode: tampered,
        bundlePath: "dist/app.js",
        metafileText,
      });
      assert.equal(byEntryHash.missingSourcemap, true);

      const genuineBound = resolver.resolve({
        bundleCode: genuine,
        bundlePath: "dist/app.js",
        metafileText,
        servedSha256: genuineHash,
      });
      assert.equal(genuineBound.missingSourcemap, false);
      assert.deepEqual(genuineBound.modules, ["src/app.ts"]);
    } finally {
      repo.cleanup();
    }
  });

  it("excludes virtual: scheme sources from module edges", () => {
    const repo = makeRepo();
    try {
      const bundleCode = "x();\n";
      const mappings = buildMappings([[{ genCol: 0, src: 1, origLine: 0, origCol: 0 }]]);
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: JSON.stringify({
          version: 3,
          sources: ["virtual:app-config", "../src/calc.ts"],
          names: [],
          mappings,
        }),
        sourceMapPath: "dist/app.js.map",
      });
      assert.deepEqual(res.modules, ["src/calc.ts"]);
      assert.equal(res.missingSourcemap, false);
    } finally {
      repo.cleanup();
    }
  });

  it("strips a #fragment from an external sourceMappingURL", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js.map"), fixture.mapText);
      const bundleCode = `${fixture.bundleCode}//# sourceMappingURL=app.js.map#build-123\n`;
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js"), bundleCode);
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        executedRanges: fixture.ranges,
      });
      assert.deepEqual(res.modules, [...EXPECTED_MODULES].sort());
      assert.equal(res.missingSourcemap, false);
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

  it("accepts raw V8 precise-coverage range entries", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js.map"), fixture.mapText);
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "dist/app.js"),
        `${fixture.bundleCode}//# sourceMappingURL=app.js.map\n`,
      );
      const firstRange = fixture.ranges[0];
      assert.ok(firstRange !== undefined);
      const rangesPath = NodePath.join(repo.dir, "ranges.json");
      NodeFS.writeFileSync(
        rangesPath,
        JSON.stringify([
          {
            functionName: "add",
            ranges: [{ startOffset: firstRange.startOffset, endOffset: firstRange.endOffset }],
          },
        ]),
      );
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
      assert.deepEqual(payload["functions"], ["src/calc.ts::add"]);
      assert.equal(payload["missingSourcemap"], false);
    } finally {
      repo.cleanup();
    }
  });

  it("refuses a tampered same-length bundle against the metafile hash", () => {
    const repo = makeRepo();
    try {
      const genuineHash = sha256("console.log(42);\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js"), "console.log(43);\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "dist/meta.json"),
        JSON.stringify({
          outputs: {
            "dist/app.js": {
              bytes: 17,
              sha256: genuineHash,
              inputs: { "src/app.ts": { bytesInOutput: 17 } },
            },
          },
        }),
      );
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
          "--metafile",
          NodePath.join(repo.dir, "dist/meta.json"),
          "--served-sha256",
          genuineHash,
        ],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const payload: unknown = JSON.parse(run.stdout ?? "");
      assert.ok(isRecord(payload));
      assert.equal(payload["missingSourcemap"], true);
      assert.deepEqual(payload["modules"], []);
    } finally {
      repo.cleanup();
    }
  });

  it("walks esbuild metafile.inputs[file].imports transitively to capture 100%-inlined constants and CSS", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "web/src"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/alpha.ts"),
        'import { RATE } from "./rates";\nimport "./alpha.css";\nexport const out = RATE * 10;\n',
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "web/src/rates.ts"), "export const RATE = 3;\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/alpha.css"),
        '@import "./tokens.css";\n.a { color: red; }\n',
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "web/src/tokens.css"), ":root { --c: red; }\n");
      const bundleCode = "console.log(30);\n";
      // Simulates esbuild --minify --metafile: rates.ts is 100% inlined so absent from
      // outputs["dist/alpha.js"].inputs, while still present in metafile.inputs["web/src/alpha.ts"].imports!
      const metafileText = JSON.stringify({
        inputs: {
          "web/src/alpha.ts": {
            bytes: 80,
            imports: [
              { path: "web/src/rates.ts", kind: "import-statement", original: "./rates" },
              { path: "web/src/alpha.css", kind: "import-statement", original: "./alpha.css" },
              { path: "react", kind: "import-statement", external: true },
            ],
          },
          "web/src/rates.ts": { bytes: 24, imports: [] },
          "web/src/alpha.css": { bytes: 42, imports: [] },
        },
        outputs: {
          "dist/alpha.js": {
            bytes: Buffer.byteLength(bundleCode, "utf-8"),
            inputs: { "web/src/alpha.ts": { bytesInOutput: 17 } },
            entryPoint: "web/src/alpha.ts",
          },
        },
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/alpha.js",
        metafileText,
      });
      assert.equal(res.missingSourcemap, false);
      assert.deepEqual(res.modules, [
        "web/src/alpha.css",
        "web/src/alpha.ts",
        "web/src/rates.ts",
        "web/src/tokens.css",
      ]);
      assert.ok(res.functions.includes(`web/src/rates.ts::${UNMAPPED_SYMBOL}`));
    } finally {
      repo.cleanup();
    }
  });

  it("computes Oxc transitive static import closure (ESM, export-from, import(), require(), tsconfig paths/extends, CSS @import) and fails open on unresolved non-bare/alias imports", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "web/src/shared"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(repo.dir, "node_modules/react"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "node_modules/react/package.json"),
        JSON.stringify({ name: "react", main: "index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "node_modules/react/index.js"),
        "export default {};\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "tsconfig.base.json"),
        `{
          // JSONC comment allowed
          "compilerOptions": {
            "baseUrl": ".",
            "paths": {
              "@rates/*": ["./web/src/shared/*"],
            }
          }
        }`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "tsconfig.json"),
        JSON.stringify({ extends: "./tsconfig.base.json" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/alpha.ts"),
        `import React from "react";
import { RATE } from "@rates/rates";
import "./alpha.css";
export { EXTRA } from "./reexport";
export async function loadDyn() { return import("./dyn"); }
export function loadCjs() { return require("./cjs-helper"); }
export function run(): number { return RATE * 10; }
`,
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/shared/rates.ts"),
        "export const RATE = 3;\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/reexport.ts"),
        "export const EXTRA = 1;\n",
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "web/src/dyn.ts"), "export const DYN = 2;\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/cjs-helper.js"),
        "module.exports = { ok: true };\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/alpha.css"),
        '/* comment */ @import "./tokens.css";\nbody { color: var(--fg); }\n',
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "web/src/tokens.css"), ":root { --fg: red; }\n");

      // Sourcemap lists ONLY web/src/alpha.ts (all constants/CSS omitted from sources[])
      const bundleCode = "function run(){return 30}\n";
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../web/src/alpha.ts"],
        names: [],
        mappings: buildMappings([[{ genCol: 0, src: 0, origLine: 6, origCol: 0 }]]),
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/alpha.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/alpha.js.map",
        executedRanges: [{ startOffset: 0, endOffset: 25, functionName: "run" }],
      });
      assert.equal(
        res.missingSourcemap,
        false,
        `unexpected diagnostics: ${res.diagnostics.join("; ")}`,
      );
      assert.deepEqual(res.modules, [
        "web/src/alpha.css",
        "web/src/alpha.ts",
        "web/src/cjs-helper.js",
        "web/src/dyn.ts",
        "web/src/reexport.ts",
        "web/src/shared/rates.ts",
        "web/src/tokens.css",
      ]);

      // Unresolvable tsconfig alias must fail open (`missingSourcemap: true`)
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "web/src/broken-alias.ts"),
        'import { NOPE } from "@rates/does-not-exist";\nexport const x = NOPE;\n',
      );
      const brokenRes = resolver.resolve({
        bundleCode: "console.log(1);\n",
        bundlePath: "dist/broken.js",
        sourceMapText: JSON.stringify({
          version: 3,
          sources: ["../web/src/broken-alias.ts"],
          names: [],
          mappings: buildMappings([[{ genCol: 0, src: 0, origLine: 0, origCol: 0 }]]),
        }),
        sourceMapPath: "dist/broken.js.map",
      });
      assert.equal(brokenRes.missingSourcemap, true);
    } finally {
      repo.cleanup();
    }
  });

  it("batches hash, resolve-sourcemap, and merge-e2e in a single cli.ts finalize-e2e process", () => {
    const repo = makeRepo();
    try {
      const fixture = unminifiedFixture();
      NodeFS.writeFileSync(NodePath.join(repo.dir, "dist/app.js.map"), fixture.mapText);
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "dist/app.js"),
        `${fixture.bundleCode}//# sourceMappingURL=app.js.map\n`,
      );
      const spansDir = NodePath.join(repo.dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(spansDir, "server.ndjson"),
        `${JSON.stringify({
          kind: "server_request",
          serverId: "srv-1",
          host: "127.0.0.1",
          port: 4000,
          reqId: "r-1",
          testToken: "t-1",
          completed: true,
          modules: ["src/config.ts"],
        })}\n`,
      );
      const inPath = NodePath.join(repo.dir, "finalize-in.json");
      const outPath = NodePath.join(repo.dir, "finalize-out.json");
      NodeFS.writeFileSync(
        inPath,
        JSON.stringify({
          repoRoot: repo.dir,
          spansDir,
          tests: [
            {
              id: "test_app.py::test_calc",
              file: "test_app.py",
              name: "test_calc",
              durationMs: 10,
              modules: [],
              functions: [],
              assets: [],
              envKeys: [],
              dirReads: [],
              unskippable: false,
            },
          ],
          clientRequests: [
            { testToken: "t-1", reqId: "r-1", host: "127.0.0.1", port: 4000, finished: true },
          ],
          tokenMap: { "t-1": { testId: "test_app.py::test_calc", workerId: "w0", order: 0 } },
          urlToRel: { "http://127.0.0.1:4000/dist/app.js": "dist/app.js" },
          browserBuckets: {
            "t-1": {
              scripts: {
                "http://127.0.0.1:4000/dist/app.js": fixture.ranges.map((r) => ({
                  functionName: r.functionName ?? "",
                  ranges: [{ startOffset: r.startOffset, endOffset: r.endOffset, count: 1 }],
                })),
              },
              scriptSourcemaps: { "http://127.0.0.1:4000/dist/app.js": "app.js.map" },
              assets: [],
              contextsUsed: ["ctx-1"],
              contextMutated: [],
              contextClosed: ["ctx-1"],
              storageStateAssets: [],
              unskippable: false,
            },
          },
        }),
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "finalize-e2e", "--input", inPath, "--out", outPath],
        { encoding: "utf-8" },
      );
      assert.equal(run.status, 0, run.stderr);
      const payload: unknown = JSON.parse(NodeFS.readFileSync(outPath, "utf-8"));
      assert.ok(isRecord(payload));
      const tests = payload["tests"];
      assert.ok(Array.isArray(tests) && tests.length === 1);
      const t0 = tests[0];
      assert.ok(isRecord(t0));
      assert.deepEqual(t0["modules"], [...EXPECTED_MODULES].sort());
      assert.deepEqual(t0["functions"], [...EXPECTED_FUNCTIONS].sort());
      const jsHashes = payload["jsFileHashes"];
      assert.ok(isRecord(jsHashes));
      for (const mod of EXPECTED_MODULES) {
        assert.ok(Object.hasOwn(jsHashes, mod), `missing jsFileHashes[${mod}]`);
      }
    } finally {
      repo.cleanup();
    }
  });

  it("Finding 1: cli.ts finalize-e2e scrubs secrets from generated browser and setup spans and marks redacted-secret", () => {
    const repo = makeRepo();
    try {
      const secret = "synth_secret_token_987654321";
      const spansDir = NodePath.join(repo.dir, "spans");
      NodeFS.mkdirSync(spansDir, { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(spansDir, "server.ndjson"),
        `${JSON.stringify({
          kind: "server_request",
          serverId: "srv-1",
          host: "127.0.0.1",
          port: 4000,
          reqId: "r-1",
          testToken: "t-1",
          completed: true,
        })}\n`,
      );
      const inPath = NodePath.join(repo.dir, "finalize-secret-in.json");
      const outPath = NodePath.join(repo.dir, "finalize-secret-out.json");
      NodeFS.writeFileSync(
        inPath,
        JSON.stringify({
          repoRoot: repo.dir,
          spansDir,
          tests: [
            {
              id: "e2e/app.spec.ts::uses secret asset",
              file: "e2e/app.spec.ts",
              name: "uses secret asset",
              durationMs: 10,
              modules: [],
              functions: [],
              assets: [],
              envKeys: [],
              dirReads: [],
              unskippable: false,
            },
          ],
          clientRequests: [
            { testToken: "t-1", reqId: "r-1", host: "127.0.0.1", port: 4000, finished: true },
          ],
          tokenMap: {
            "t-1": { testId: "e2e/app.spec.ts::uses secret asset", workerId: "w0", order: 0 },
          },
          browserBuckets: {
            "t-1": {
              scripts: {},
              scriptSourcemaps: {},
              assets: [`public/asset-${secret}.txt`],
              contextsUsed: ["ctx-1"],
              contextMutated: [],
              contextClosed: ["ctx-1"],
              storageStateAssets: [],
              unskippable: false,
            },
          },
          setupSpans: {
            "__suite_setup__:global": {
              assets: [`setup/leak-${secret}.json`],
            },
          },
        }),
      );
      const cliPath = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
      const run = spawnSync(
        process.execPath,
        [cliPath, "finalize-e2e", "--input", inPath, "--out", outPath],
        {
          encoding: "utf-8",
          env: { ...process.env, MY_SYNTHETIC_API_SECRET: secret },
        },
      );
      assert.equal(run.status, 0, run.stderr);
      const rawOut = NodeFS.readFileSync(outPath, "utf-8");
      assert.equal(
        rawOut.includes(secret),
        false,
        `finalize-e2e output leaked plaintext secret:\n${rawOut}`,
      );
      const payload: unknown = JSON.parse(rawOut);
      assert.ok(isRecord(payload));
      assert.equal(payload["scrubbed"], true);
      const tests = payload["tests"];
      assert.ok(Array.isArray(tests) && tests.length === 1);
      const t0 = tests[0];
      assert.ok(isRecord(t0));
      assert.equal(t0["unskippable"], true);
      assert.equal(t0["unskippableReason"], "redacted-secret");
    } finally {
      repo.cleanup();
    }
  });
});

describe("Review regression checks (Findings 3, 4, 5, 13)", () => {
  it("Finding 3: resolves tsconfig references, package.json # imports, exact .js over .ts, and fails open on unresolved aliases/dynamic imports/SFCs", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "src/lib"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(repo.dir, "node_modules/real-ext-pkg"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "node_modules/real-ext-pkg/package.json"),
        JSON.stringify({ name: "real-ext-pkg", main: "index.js" }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "node_modules/real-ext-pkg/index.js"),
        "export const EXT = 1;\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "package.json"),
        JSON.stringify({
          name: "ref-test",
          imports: {
            "#lib/*": "./src/lib/*.ts",
          },
        }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "tsconfig.json"),
        JSON.stringify({ files: [], references: [{ path: "./tsconfig.app.json" }] }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "tsconfig.app.json"),
        JSON.stringify({
          compilerOptions: {
            baseUrl: ".",
            paths: {
              "@/*": ["./src/*"],
            },
          },
        }),
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/rates.ts"), "export const RATE = 5;\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/lib/c.ts"), "export const C = 9;\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/b.js"), "export const B = 'js';\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/b.ts"), "export const B = 'ts';\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/entry.ts"),
        `import path from "node:path";
import { EXT } from "real-ext-pkg";
import { RATE } from "@/rates";
import { C } from "#lib/c";
import { B } from "./b.js";
export const total = [path.sep, EXT, RATE, C, B].join(":");
`,
      );

      const resolver = new VlqSourceMapResolver(repo.dir);
      const okDiag: string[] = [];
      const okClosure = resolver.collectStaticImportClosure(["src/entry.ts"], okDiag);
      assert.equal(okClosure.unresolvable, false, `unexpected diag: ${okDiag.join("; ")}`);
      assert.deepEqual(okClosure.modules, [
        "src/b.js",
        "src/entry.ts",
        "src/lib/c.ts",
        "src/rates.ts",
      ]);

      // Unresolved alias / bare / #subpath / dynamic import / import.meta.glob / .vue SFC MUST fail open
      const failOpenCases: Array<[string, string]> = [
        ["src/bad-alias.ts", 'import { X } from "~/k";\nexport const v = X;\n'],
        ["src/bad-subpath.ts", 'import { K } from "#k";\nexport const v = K;\n'],
        [
          "src/bad-bare.ts",
          'import { Z } from "not-installed-anywhere-pkg";\nexport const v = Z;\n',
        ],
        ["src/bad-glob.ts", 'export const mods = import.meta.glob("./*.ts");\n'],
        [
          "src/bad-dyn-import.ts",
          `export const load = (k: string) => import(\`./\${"$"}{k}.ts\`);\n`,
        ],
        ["src/bad-dyn-req.ts", "export const load = (k: string) => require(k);\n"],
        ["src/bad-vue.ts", 'import App from "./App.vue";\nexport const v = App;\n'],
      ];
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/App.vue"),
        '<script setup>import { RATE } from "@/rates";</script><template>{{ RATE }}</template>\n',
      );
      for (const [rel, code] of failOpenCases) {
        NodeFS.writeFileSync(NodePath.join(repo.dir, rel), code);
        const diag: string[] = [];
        const res = resolver.collectStaticImportClosure([rel], diag);
        assert.equal(
          res.unresolvable,
          true,
          `${rel} must fail open (unresolvable: true), got modules=${JSON.stringify(res.modules)}`,
        );
      }
    } finally {
      repo.cleanup();
    }
  });

  it("Finding 4: metafile traversal continues through node_modules intermediaries to reach inlined repo files", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "src"), { recursive: true });
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/entry.ts"), "export const x = 1;\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/cfg.ts"), "export const CFG = 42;\n");
      const bundleCode = "console.log(42);\n";
      const metafileText = JSON.stringify({
        inputs: {
          "src/entry.ts": {
            bytes: 20,
            imports: [{ path: "node_modules/p/index.js", kind: "import-statement" }],
          },
          "node_modules/p/index.js": {
            bytes: 20,
            imports: [{ path: "src/cfg.ts", kind: "import-statement" }],
          },
          "src/cfg.ts": { bytes: 20, imports: [] },
        },
        outputs: {
          "dist/app.js": {
            bytes: Buffer.byteLength(bundleCode, "utf-8"),
            inputs: { "src/entry.ts": { bytesInOutput: 17 } },
          },
        },
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        metafileText,
      });
      assert.equal(res.missingSourcemap, false);
      assert.deepEqual(res.modules, ["src/cfg.ts", "src/entry.ts"]);
    } finally {
      repo.cleanup();
    }
  });

  it("Finding 5: parses CSS @import without whitespace, url(), CSS Modules composes, and SCSS @use/@forward with _partials", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "styles"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "styles/a.css"),
        `@import"b.css";
.icon { background: url("./icon.svg"); }
.ext { background: url("https://example.com/x.png"); }
.inline { background: url("data:image/svg+xml,<svg/>"); }
.clip { clip-path: url(#mask); }
.btn { composes: baseBtn from "./base.module.css"; color: red; }
`,
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "styles/b.css"), "body { margin: 0; }\n");
      NodeFS.writeFileSync(NodePath.join(repo.dir, "styles/icon.svg"), "<svg></svg>\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "styles/base.module.css"),
        ".baseBtn { padding: 4px; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "styles/main.scss"),
        `@use "./vars";
@forward "./mixins";
.x { color: $c; }
`,
      );
      NodeFS.writeFileSync(NodePath.join(repo.dir, "styles/_vars.scss"), "$c: red;\n");
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "styles/_mixins.scss"),
        "@mixin box { display: block; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "styles/broken.scss"),
        '@use "./does-not-exist";\n',
      );

      const resolver = new VlqSourceMapResolver(repo.dir);
      const cssDiag: string[] = [];
      const cssRes = resolver.collectStaticImportClosure(["styles/a.css"], cssDiag);
      assert.equal(cssRes.unresolvable, false, `unexpected diag: ${cssDiag.join("; ")}`);
      assert.deepEqual(cssRes.modules, [
        "styles/a.css",
        "styles/b.css",
        "styles/base.module.css",
        "styles/icon.svg",
      ]);

      const scssDiag: string[] = [];
      const scssRes = resolver.collectStaticImportClosure(["styles/main.scss"], scssDiag);
      assert.equal(scssRes.unresolvable, false, `unexpected diag: ${scssDiag.join("; ")}`);
      assert.deepEqual(scssRes.modules, [
        "styles/_mixins.scss",
        "styles/_vars.scss",
        "styles/main.scss",
      ]);

      const brokenDiag: string[] = [];
      const brokenRes = resolver.collectStaticImportClosure(["styles/broken.scss"], brokenDiag);
      assert.equal(brokenRes.unresolvable, true);
    } finally {
      repo.cleanup();
    }
  });

  it("Finding 13: zero-count subtraction with afterHole=true does not probe backward into preceding unexecuted function", () => {
    const repo = makeRepo();
    try {
      const code = "function neverCalled(){};live()";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "a.js"), code);
      const mapText = JSON.stringify({
        version: 3,
        sources: ["a.js"],
        names: [],
        mappings: "AAAA,wBAAwB",
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode: code,
        bundlePath: "a.js",
        sourceMapText: mapText,
        sourceMapPath: "a.js.map",
        executedRanges: [
          {
            startOffset: 24,
            endOffset: 31,
            functionName: "",
            skipGoverningSegment: true,
          },
        ],
      });
      assert.equal(res.missingSourcemap, false);
      assert.equal(
        res.functions.includes("a.js::neverCalled"),
        false,
        `backward probe attributed unexecuted function after zero-count hole: ${JSON.stringify(res.functions)}`,
      );
    } finally {
      repo.cleanup();
    }
  });

  it("resolves symlinked monorepo workspace package.json exports and fails open on missing subpaths", () => {
    const repo = makeRepo();
    try {
      NodeFS.mkdirSync(NodePath.join(repo.dir, "apps/web/src"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(repo.dir, "packages/shared/dist/esm"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(repo.dir, "node_modules/@mono"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/package.json"),
        JSON.stringify({
          name: "@mono/shared",
          type: "module",
          exports: {
            ".": { import: { types: "./dist/esm/index.d.ts", default: "./dist/esm/index.js" } },
            "./fmt": { default: "./dist/esm/fmt.js" },
            "./sub/*": { default: "./dist/esm/*.js" },
          },
        }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/dist/esm/index.js"),
        'export { fmt } from "./fmt.js";\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/dist/esm/fmt.js"),
        'export function fmt(x) { return "v1:" + x; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/dist/esm/wild.js"),
        'export const wild = "ok";\n',
      );
      NodeFS.symlinkSync(
        NodePath.join(repo.dir, "packages/shared"),
        NodePath.join(repo.dir, "node_modules/@mono/shared"),
        "dir",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "apps/web/src/ok.ts"),
        'import { fmt } from "@mono/shared";\nimport { fmt as fmt2 } from "@mono/shared/fmt";\nimport { wild } from "@mono/shared/sub/wild";\nexport const out = fmt("a") + fmt2("b") + wild;\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "apps/web/src/broken.ts"),
        'import { x } from "@mono/shared/missing";\nexport const out = x;\n',
      );

      const resolver = new VlqSourceMapResolver(repo.dir);
      const okDiag: string[] = [];
      const okRes = resolver.collectStaticImportClosure(["apps/web/src/ok.ts"], okDiag);
      assert.equal(okRes.unresolvable, false, `unexpected diag: ${okDiag.join("; ")}`);
      assert.deepEqual(okRes.modules, [
        "apps/web/src/ok.ts",
        "packages/shared/dist/esm/fmt.js",
        "packages/shared/dist/esm/index.js",
        "packages/shared/dist/esm/wild.js",
      ]);

      const brokenDiag: string[] = [];
      const brokenRes = resolver.collectStaticImportClosure(["apps/web/src/broken.ts"], brokenDiag);
      assert.equal(brokenRes.unresolvable, true);
    } finally {
      repo.cleanup();
    }
  });

  it("handles large single-line minified source maps with O(log S) VLQ lookup and exact afterHole semantics", () => {
    const repo = makeRepo();
    try {
      const fnCount = 2000;
      const origLines: string[] = [];
      for (let i = 0; i < fnCount; i++) {
        origLines.push(`function f${i}(){return ${i};}`);
      }
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src.js"), `${origLines.join("\n")}\n`);

      const encVlq = (val: number): string => {
        const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let v = val < 0 ? (-val << 1) | 1 : val << 1;
        let s = "";
        do {
          let d = v & 31;
          v >>>= 5;
          if (v > 0) d |= 32;
          s += b64[d] ?? "";
        } while (v > 0);
        return s;
      };
      const segs: string[] = ["AAAA"];
      const chunks: string[] = ["function f0(){return 0;}"];
      const offsets: number[] = [0];
      let prevCol = 0;
      for (let i = 1; i < fnCount; i++) {
        const chunk = `function f${i}(){return ${i};}`;
        const curCol = prevCol + (chunks[i - 1]?.length ?? 0);
        offsets.push(curCol);
        segs.push(encVlq(curCol - prevCol) + encVlq(0) + encVlq(1) + encVlq(0));
        chunks.push(chunk);
        prevCol = curCol;
      }
      const bundleCode = chunks.join("");
      const mapText = JSON.stringify({
        version: 3,
        sources: ["src.js"],
        names: [],
        mappings: segs.join(","),
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const t0 = performance.now();
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/bundle.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/bundle.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: bundleCode.length, functionName: "" },
          { startOffset: 0, endOffset: chunks[0]?.length ?? 0, functionName: "f0" },
        ],
      });
      const elapsedMs = performance.now() - t0;
      assert.equal(res.missingSourcemap, false);
      assert.ok(res.functions.includes("src.js::f0"));
      assert.ok(res.functions.includes(`src.js::f${fnCount - 1}`));
      assert.ok(
        elapsedMs < 2000,
        `expected <2000ms for 2000-segment minified map, took ${elapsedMs}ms`,
      );

      // Verify skipGoverningSegment (afterHole) starts at f1000 without pulling in f999
      const holeStart = offsets[1000] ?? 0;
      const holeEnd = offsets[1001] ?? bundleCode.length;
      const holeRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/bundle.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/bundle.js.map",
        executedRanges: [
          {
            startOffset: holeStart,
            endOffset: holeEnd,
            functionName: "",
            skipGoverningSegment: true,
          },
        ],
      });
      assert.equal(holeRes.missingSourcemap, false);
      assert.ok(holeRes.functions.includes("src.js::f1000"));
      assert.equal(holeRes.functions.includes("src.js::f999"), false);
      assert.equal(holeRes.functions.includes("src.js::f1001"), false);
    } finally {
      repo.cleanup();
    }
  });

  it("attributes bundler-inlined cross-file, workspace-barrel, partial, same-file, and JSX functions without losing sibling precision", () => {
    const repo = makeRepo();
    try {
      // 1. Exact Vite 8 / Rolldown failing input: other() inlined into lazyText() with 0 VLQ segments into src/other.ts
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/other.ts"),
        'export function other() { return "o1"; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/lazy.ts"),
        'import { other } from "./other.ts";\nexport function lazyText() { return "lazy-" + other(); }\n',
      );
      const bundleCode = "export function lazyText(){return`lazy-o1`}";
      const lazyPos = posOf(
        'import { other } from "./other.ts";\nexport function lazyText() { return "lazy-" + other(); }\n',
        'return "lazy-"',
      );
      const mapText = JSON.stringify({
        version: 3,
        sources: ["../src/other.ts", "../src/lazy.ts"],
        names: [],
        mappings: buildMappings([
          [
            {
              genCol: genColOf(bundleCode, "return`lazy-o1`"),
              src: 1,
              origLine: lazyPos.line,
              origCol: lazyPos.col,
            },
          ],
        ]),
      });
      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/lazy.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/lazy.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: bundleCode.length, functionName: "lazyText" },
        ],
      });
      assert.equal(res.missingSourcemap, false);
      assert.ok(res.modules.includes("src/other.ts"));
      assert.ok(res.functions.includes("src/lazy.ts::lazyText"));
      assert.ok(
        res.functions.includes("src/other.ts::other"),
        `expected inlined src/other.ts::other in ${JSON.stringify(res.functions)}`,
      );
      assert.ok(
        res.functions.includes(`src/other.ts::${UNMAPPED_SYMBOL}`),
        `expected unsegmented source fail-open for src/other.ts in ${JSON.stringify(res.functions)}`,
      );

      // 2. Partial inlining through a symlinked workspace barrel + same-file helper inlining + JSX
      NodeFS.mkdirSync(NodePath.join(repo.dir, "packages/shared/esm"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(repo.dir, "node_modules/@mono"), { recursive: true });
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/package.json"),
        JSON.stringify({
          name: "@mono/shared",
          type: "module",
          exports: { ".": { default: "./esm/index.js" } },
        }),
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/esm/other.js"),
        'export function inlined() { return "ws1"; }\n' +
          'export function kept() { return "k1"; }\n' +
          'export function unrelated() { return "u1"; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "packages/shared/esm/index.js"),
        'export { inlined, kept, unrelated } from "./other.js";\n',
      );
      NodeFS.symlinkSync(
        NodePath.join(repo.dir, "packages/shared"),
        NodePath.join(repo.dir, "node_modules/@mono/shared"),
        "dir",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/badge.tsx"),
        'export function Badge() { return "badge-v1"; }\nexport function unusedBadge() { return "ub"; }\n',
      );
      const appCode =
        'import { inlined, kept } from "@mono/shared";\n' +
        'import { Badge } from "./badge.tsx";\n' +
        'function localHelper() { return "lh1"; }\n' +
        'export function unusedSibling() { return "us"; }\n' +
        "export function renderView() { return kept() + inlined() + localHelper() + String(<Badge />); }\n";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/view.tsx"), appCode);

      // Bundle keeps kept() (so other.js HAS a segment) and inlines inlined(), localHelper(), and Badge()
      const viewBundle = 'function k(){return"k1"}export function r(){return k()+"ws1lh1badge-v1"}';
      const keptPos = posOf(
        'export function inlined() { return "ws1"; }\nexport function kept() { return "k1"; }\nexport function unrelated() { return "u1"; }\n',
        'return "k1"',
      );
      const viewPos = posOf(appCode, "return kept()");
      const viewMap = JSON.stringify({
        version: 3,
        sources: ["../packages/shared/esm/other.js", "../src/view.tsx"],
        names: [],
        mappings: buildMappings([
          [
            {
              genCol: genColOf(viewBundle, 'return"k1"'),
              src: 0,
              origLine: keptPos.line,
              origCol: keptPos.col,
            },
            {
              genCol: genColOf(viewBundle, "return k()"),
              src: 1,
              origLine: viewPos.line,
              origCol: viewPos.col,
            },
          ],
        ]),
      });
      const rStart = viewBundle.indexOf("export function r");
      const viewRes = resolver.resolve({
        bundleCode: viewBundle,
        bundlePath: "dist/view.js",
        sourceMapText: viewMap,
        sourceMapPath: "dist/view.js.map",
        executedRanges: [
          { startOffset: rStart, endOffset: viewBundle.length, functionName: "r" },
          { startOffset: 0, endOffset: rStart, functionName: "k" },
        ],
      });
      assert.equal(viewRes.missingSourcemap, false);
      assert.ok(viewRes.functions.includes("src/view.tsx::renderView"));
      assert.ok(viewRes.functions.includes("src/view.tsx::localHelper"));
      assert.ok(viewRes.functions.includes("packages/shared/esm/other.js::inlined"));
      assert.ok(viewRes.functions.includes("packages/shared/esm/other.js::kept"));
      assert.ok(viewRes.functions.includes("src/badge.tsx::Badge"));
      // Unreferenced sibling functions must remain skipped
      assert.equal(viewRes.functions.includes("src/view.tsx::unusedSibling"), false);
      assert.equal(viewRes.functions.includes("packages/shared/esm/other.js::unrelated"), false);
      assert.equal(viewRes.functions.includes("src/badge.tsx::unusedBadge"), false);

      // 3. Top-level bare function reference assignment (e.g. window.__keep = neverCalledFn)
      //    must NOT pull in the uncalled function, while top-level calls MUST still pull in callees.
      const keepCode =
        'export function usedTop() { return "u1"; }\n' +
        'export function neverCalledTop() { return "n1"; }\n' +
        "(globalThis as Record<string, unknown>).__keep = neverCalledTop;\n" +
        "const out = usedTop();\nexport const RES = out;\n";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/keep.ts"), keepCode);
      const keepBundle =
        'function u(){return"u1"}function n(){return"n1"}globalThis.__keep=n;export const RES=u();';
      const uPos = posOf(keepCode, 'return "u1"');
      const gPos = posOf(keepCode, "(globalThis");
      const keepMap = JSON.stringify({
        version: 3,
        sources: ["../src/keep.ts"],
        names: [],
        mappings: buildMappings([
          [
            {
              genCol: genColOf(keepBundle, 'return"u1"'),
              src: 0,
              origLine: uPos.line,
              origCol: uPos.col,
            },
            {
              genCol: genColOf(keepBundle, "globalThis.__keep"),
              src: 0,
              origLine: gPos.line,
              origCol: gPos.col,
            },
          ],
        ]),
      });
      const keepRes = resolver.resolve({
        bundleCode: keepBundle,
        bundlePath: "dist/keep.js",
        sourceMapText: keepMap,
        sourceMapPath: "dist/keep.js.map",
        executedRanges: [
          { startOffset: 0, endOffset: keepBundle.indexOf("function n"), functionName: "u" },
          {
            startOffset: keepBundle.indexOf("globalThis.__keep"),
            endOffset: keepBundle.length,
            functionName: "",
          },
        ],
      });
      assert.equal(keepRes.missingSourcemap, false);
      assert.ok(keepRes.functions.includes("src/keep.ts::usedTop"));
      assert.equal(
        keepRes.functions.includes("src/keep.ts::neverCalledTop"),
        false,
        `bare top-level ref must not attribute neverCalledTop: ${JSON.stringify(keepRes.functions)}`,
      );

      // 4. Conditional dispatch in a router/split chunk must attribute same-chunk static
      //    callees (sound even when a callee also has segments elsewhere in the chunk) while
      //    still NOT smearing external split-chunk callees profiled in their own chunks.
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/tiny-inlined.ts"),
        'export function tinyInlined() { return "t1"; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/untaken-local.ts"),
        'export function untakenLocal() { return "ul1"; }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/split-shared.ts"),
        'export function splitShared(x: number) { return "s-" + x; }\n',
      );
      const routerCode =
        'import { tinyInlined } from "./tiny-inlined.ts";\n' +
        'import { untakenLocal } from "./untaken-local.ts";\n' +
        'import { splitShared } from "./split-shared.ts";\n' +
        "export function dispatch(mode: number) {\n" +
        '  if (mode === 0) return "ok-" + tinyInlined();\n' +
        "  if (mode === 1) return untakenLocal();\n" +
        "  return splitShared(mode);\n" +
        "}\n";
      NodeFS.writeFileSync(NodePath.join(repo.dir, "src/router.ts"), routerCode);
      const routerBundle =
        'import{s}from"./shared-chunk.js";' +
        'function u(){return"ul1"}' +
        'export function d(m){if(m===0)return"ok-t1";if(m===1)return u();return s(m)}';
      const uLocPos = posOf('export function untakenLocal() { return "ul1"; }\n', 'return "ul1"');
      const dPos = posOf(routerCode, "export function dispatch");
      const routerMap = JSON.stringify({
        version: 3,
        sources: ["../src/tiny-inlined.ts", "../src/untaken-local.ts", "../src/router.ts"],
        names: [],
        mappings: buildMappings([
          [
            {
              genCol: genColOf(routerBundle, 'return"ul1"'),
              src: 1,
              origLine: uLocPos.line,
              origCol: uLocPos.col,
            },
            {
              genCol: genColOf(routerBundle, "export function d"),
              src: 2,
              origLine: dPos.line,
              origCol: dPos.col,
            },
          ],
        ]),
      });
      const dStart = routerBundle.indexOf("export function d");
      const routerRes = resolver.resolve({
        bundleCode: routerBundle,
        bundlePath: "dist/router.js",
        sourceMapText: routerMap,
        sourceMapPath: "dist/router.js.map",
        executedRanges: [
          { startOffset: dStart, endOffset: routerBundle.length, functionName: "d" },
        ],
      });
      assert.equal(routerRes.missingSourcemap, false);
      assert.ok(routerRes.functions.includes("src/router.ts::dispatch"));
      assert.ok(
        routerRes.functions.includes("src/tiny-inlined.ts::tinyInlined"),
        `expected inlined tinyInlined in ${JSON.stringify(routerRes.functions)}`,
      );
      assert.ok(
        routerRes.functions.includes("src/untaken-local.ts::untakenLocal"),
        `same-chunk static callee must be attributed even when segmented elsewhere: ${JSON.stringify(routerRes.functions)}`,
      );
      assert.equal(
        routerRes.functions.includes("src/split-shared.ts::splitShared"),
        false,
        `external split-chunk callee must not be attributed: ${JSON.stringify(routerRes.functions)}`,
      );
    } finally {
      repo.cleanup();
    }
  });

  it("attributes a minified esbuild callee inlined at a direct call site even when also referenced as a value elsewhere in the chunk", () => {
    const repo = makeRepo();
    try {
      const esbuildBin = NodePath.resolve(
        NodePath.dirname(fileURLToPath(import.meta.url)),
        "../../node_modules/.bin/esbuild",
      );
      assert.ok(NodeFS.existsSync(esbuildBin), `expected esbuild binary at ${esbuildBin}`);
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/fmt.ts"),
        "export function fmt(x: string): string { return x; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/a.ts"),
        'import { fmt } from "./fmt.ts";\nexport function runA(): string { return fmt("val"); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/b.ts"),
        'import { fmt } from "./fmt.ts";\nexport function runB(): string { return ["1", "2"].map(fmt).join(","); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/entry.ts"),
        'import { runA } from "./a.ts";\nimport { runB } from "./b.ts";\n' +
          "(globalThis as Record<string, unknown>).__runA = runA;\n" +
          "(globalThis as Record<string, unknown>).__runB = runB;\n",
      );

      const build = spawnSync(
        esbuildBin,
        [
          "src/entry.ts",
          "--bundle",
          "--minify",
          "--sourcemap",
          "--format=esm",
          "--outfile=dist/app.js",
        ],
        { cwd: repo.dir, encoding: "utf-8" },
      );
      assert.equal(build.status, 0, `esbuild failed: ${build.stderr}`);

      const bundleCode = NodeFS.readFileSync(NodePath.join(repo.dir, "dist/app.js"), "utf-8");
      const mapText = NodeFS.readFileSync(NodePath.join(repo.dir, "dist/app.js.map"), "utf-8");
      // Locate only runA's minified function body (`function X(){return"val"}`), simulating
      // test A executing runA() without executing runB() or the uninlined fmt() copy.
      const runAMatch = /function [A-Za-z_$][A-Za-z0-9_$]*\(\)\{return"val"\}/.exec(bundleCode);
      assert.ok(
        runAMatch && runAMatch.index !== undefined,
        `expected inlined runA in: ${bundleCode}`,
      );

      const resolver = new VlqSourceMapResolver(repo.dir);
      const res = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [
          {
            startOffset: runAMatch.index,
            endOffset: runAMatch.index + runAMatch[0].length,
            functionName: "runA",
          },
        ],
      });
      assert.equal(res.missingSourcemap, false);
      assert.ok(
        res.functions.includes("src/a.ts::runA"),
        `missing runA: ${JSON.stringify(res.functions)}`,
      );
      assert.ok(
        res.functions.includes("src/fmt.ts::fmt"),
        `expected inlined src/fmt.ts::fmt to be attributed even when fmt has segments elsewhere in the chunk: ${JSON.stringify(res.functions)}`,
      );
      assert.equal(
        res.functions.includes("src/b.ts::runB"),
        false,
        `unrelated runB must not be attributed: ${JSON.stringify(res.functions)}`,
      );
    } finally {
      repo.cleanup();
    }
  });

  it("attributes indirect sequence, conditional, logical, and member-alias callees in minified esbuild without smearing route tables", () => {
    const repo = makeRepo();
    try {
      const esbuildBin = NodePath.resolve(
        NodePath.dirname(fileURLToPath(import.meta.url)),
        "../../node_modules/.bin/esbuild",
      );
      assert.ok(NodeFS.existsSync(esbuildBin), `expected esbuild binary at ${esbuildBin}`);

      // Repro A: (0, fmt)("val") in a.ts with ["1","2"].map(fmt) in b.ts
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/fmt.ts"),
        "export function fmt(x: string): string { return x; }\n" +
          "export function unusedFmt(x: string): string { return x + '!'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/prod-fmt.ts"),
        "export function prodFmt(x: string): string { return 'P:' + x; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/dbg-fmt.ts"),
        "export function dbgFmt(x: string): string { return 'D:' + x; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/decoy.ts"),
        "export function decoyRoute(): string { return 'decoy'; }\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/a.ts"),
        'import { fmt } from "./fmt.ts";\n' +
          'export function runSeq(): string { return (0, fmt)("val-seq"); }\n' +
          'export function runLog(): string { return (true && fmt)("val-log"); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/cond.ts"),
        'import { prodFmt } from "./prod-fmt.ts";\n' +
          'import { dbgFmt } from "./dbg-fmt.ts";\n' +
          "export function runCond(): string {\n" +
          '  const chosen = process.env.NODE_ENV === "production" ? prodFmt : dbgFmt;\n' +
          '  return chosen("val-cond");\n' +
          "}\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/ns-user.ts"),
        'import * as ns from "./fmt.ts";\n' +
          "export function runAliasMember(): string {\n" +
          "  const g = ns.fmt;\n" +
          '  return g("val-mem");\n' +
          "}\n" +
          "export function runSeqMember(): string {\n" +
          '  return (0, ns.fmt)("val-seq-mem");\n' +
          "}\n",
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/b.ts"),
        'import { fmt } from "./fmt.ts";\n' +
          'import { prodFmt } from "./prod-fmt.ts";\n' +
          'export function runB(): string { return ["1", "2"].map(fmt).join(",") + ["3"].map(prodFmt).join(""); }\n',
      );
      NodeFS.writeFileSync(
        NodePath.join(repo.dir, "src/entry.ts"),
        'import { runSeq, runLog } from "./a.ts";\n' +
          'import { runCond } from "./cond.ts";\n' +
          'import { runAliasMember, runSeqMember } from "./ns-user.ts";\n' +
          'import { runB } from "./b.ts";\n' +
          'import { decoyRoute } from "./decoy.ts";\n' +
          "export const ROUTES = { seq: runSeq, log: runLog, cond: runCond, mem: runAliasMember, seqMem: runSeqMember, b: runB, decoy: decoyRoute };\n" +
          "(globalThis as Record<string, unknown>).__ROUTES = ROUTES;\n",
      );

      const build = spawnSync(
        esbuildBin,
        [
          "src/entry.ts",
          "--bundle",
          "--minify",
          "--sourcemap",
          "--format=esm",
          '--define:process.env.NODE_ENV="production"',
          "--outfile=dist/app.js",
        ],
        { cwd: repo.dir, encoding: "utf-8" },
      );
      assert.equal(build.status, 0, `esbuild failed: ${build.stderr}`);

      const bundleCode = NodeFS.readFileSync(NodePath.join(repo.dir, "dist/app.js"), "utf-8");
      const mapText = NodeFS.readFileSync(NodePath.join(repo.dir, "dist/app.js.map"), "utf-8");
      const resolver = new VlqSourceMapResolver(repo.dir);

      const rangeForLiteral = (lit: string): { startOffset: number; endOffset: number } => {
        const idx = bundleCode.indexOf(lit);
        assert.ok(idx >= 0, `expected ${lit} in minified bundle:\n${bundleCode}`);
        return { startOffset: idx, endOffset: idx + lit.length };
      };

      // 1. Sequence callee `(0, fmt)("val-seq")`
      const seqRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"val-seq"'), functionName: "runSeq" }],
      });
      assert.ok(
        seqRes.functions.includes("src/fmt.ts::fmt"),
        `expected src/fmt.ts::fmt for (0, fmt)(), got ${JSON.stringify(seqRes.functions)}`,
      );
      assert.equal(seqRes.functions.includes("src/b.ts::runB"), false);
      assert.equal(seqRes.functions.includes("src/decoy.ts::decoyRoute"), false);

      // 2. Logical callee `(true && fmt)("val-log")`
      const logRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"val-log"'), functionName: "runLog" }],
      });
      assert.ok(
        logRes.functions.includes("src/fmt.ts::fmt"),
        `expected src/fmt.ts::fmt for (true && fmt)(), got ${JSON.stringify(logRes.functions)}`,
      );

      // 3. Conditional alias `const chosen = process.env.NODE_ENV === "production" ? prodFmt : dbgFmt; return chosen("val-cond");`
      const condRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"val-cond"'), functionName: "runCond" }],
      });
      assert.ok(
        condRes.functions.includes("src/prod-fmt.ts::prodFmt"),
        `expected src/prod-fmt.ts::prodFmt for conditional alias, got ${JSON.stringify(condRes.functions)}`,
      );
      assert.equal(condRes.functions.includes("src/decoy.ts::decoyRoute"), false);

      // 4. Member alias `const g = ns.fmt; g("val-mem")` keeps namespace precision (no unusedFmt!)
      const memRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"val-mem"'), functionName: "runAliasMember" }],
      });
      assert.ok(
        memRes.functions.includes("src/fmt.ts::fmt"),
        `expected src/fmt.ts::fmt for const g = ns.fmt; g(), got ${JSON.stringify(memRes.functions)}`,
      );
      assert.equal(
        memRes.functions.includes("src/fmt.ts::unusedFmt"),
        false,
        `member alias must not smear unusedFmt: ${JSON.stringify(memRes.functions)}`,
      );

      // 5. Sequence member callee `(0, ns.fmt)("val-seq-mem")` keeps namespace precision
      const seqMemRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"val-seq-mem"'), functionName: "runSeqMember" }],
      });
      assert.ok(
        seqMemRes.functions.includes("src/fmt.ts::fmt"),
        `expected src/fmt.ts::fmt for (0, ns.fmt)(), got ${JSON.stringify(seqMemRes.functions)}`,
      );
      assert.equal(seqMemRes.functions.includes("src/fmt.ts::unusedFmt"), false);

      // 6. Inert route table in entry.ts must NOT smear runSeq/runCond/fmt into decoyRoute!
      const decoyRes = resolver.resolve({
        bundleCode,
        bundlePath: "dist/app.js",
        sourceMapText: mapText,
        sourceMapPath: "dist/app.js.map",
        executedRanges: [{ ...rangeForLiteral('"decoy"'), functionName: "decoyRoute" }],
      });
      assert.ok(decoyRes.functions.includes("src/decoy.ts::decoyRoute"));
      assert.equal(decoyRes.functions.includes("src/fmt.ts::fmt"), false);
      assert.equal(decoyRes.functions.includes("src/prod-fmt.ts::prodFmt"), false);
    } finally {
      repo.cleanup();
    }
  });
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
