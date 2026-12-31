/**
 * Zero-dependency pure-TypeScript reader for LLVM source-based code coverage
 * (`rustc -C instrument-coverage`):
 *
 * 1. Reads `__llvm_covmap` and `__llvm_covfun` sections directly from ELF64 (Linux) or
 *    Mach-O 64 (macOS) compiled Rust test binaries (once per binary).
 * 2. Reads `.profraw` raw profile files (LLVM raw profile versions 8, 9, 10, 11) written
 *    by each individual test run (`LLVM_PROFILE_FILE=...`) in ~1ms with zero external
 *    `llvm-profdata` or `llvm-cov` binaries required.
 * 3. Strictly self-validates section sizes, header bounds, and alignment; returns `undefined`
 *    on any unrecognized format version so callers fail open cleanly.
 */
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import * as NodeZlib from "node:zlib";
import type { FileHashes } from "../../domain/types.ts";

const PROFRAW_MAGIC_64 = 0xff6c70726f667281n;
const VERSION_MASK = 0x00ffffffffffffffn;

export interface BinaryCoverageIndex {
  /** 64-bit LLVM MD5 NameRef -> list of repo-relative `.rs` source files defining/expanding the function. */
  filesByNameRef: Map<bigint, string[]>;
  /** Optional pre-decoded NameRef -> mangled name map (cached once per binary for repo functions). */
  namesByRef?: Map<bigint, string> | undefined;
}

export interface ExecutedRustFunction {
  nameRef: bigint;
  mangledName: string;
  files: string[];
}

function llvmMd5U64(data: Buffer): bigint {
  const digest = NodeCrypto.createHash("md5").update(data).digest();
  return digest.readBigUInt64LE(0);
}

function readUleb128(buf: Buffer, offset: number): { value: number; next: number } | undefined {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos];
    if (byte === undefined) return undefined;
    pos++;
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) {
      return { value: result, next: pos };
    }
    shift += 7;
    if (shift > 49) return undefined;
  }
  return undefined;
}

function align8(n: number): number {
  return (n + 7) & ~7;
}

function extractElf64Sections(buf: Buffer): Map<string, Buffer> | undefined {
  if (buf.length < 64) return undefined;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return undefined;
  // Require 64-bit little-endian ELF
  if (buf[4] !== 2 || buf[5] !== 1) return undefined;

  const shoff = Number(buf.readBigUInt64LE(40));
  const shentsize = buf.readUInt16LE(58);
  const shnum = buf.readUInt16LE(60);
  const shstrndx = buf.readUInt16LE(62);
  if (
    shoff <= 0 ||
    shentsize < 64 ||
    shnum === 0 ||
    shstrndx >= shnum ||
    shoff + shnum * shentsize > buf.length
  ) {
    return undefined;
  }

  const strHdr = shoff + shstrndx * shentsize;
  const strOff = Number(buf.readBigUInt64LE(strHdr + 24));
  const strSize = Number(buf.readBigUInt64LE(strHdr + 32));
  if (strOff < 0 || strSize < 0 || strOff + strSize > buf.length) return undefined;
  const strtab = buf.subarray(strOff, strOff + strSize);

  const sections = new Map<string, Buffer>();
  for (let i = 0; i < shnum; i++) {
    const hdr = shoff + i * shentsize;
    const nameOff = buf.readUInt32LE(hdr);
    const secOff = Number(buf.readBigUInt64LE(hdr + 24));
    const secSize = Number(buf.readBigUInt64LE(hdr + 32));
    if (nameOff >= strtab.length || secOff < 0 || secSize < 0 || secOff + secSize > buf.length) {
      continue;
    }
    const nul = strtab.indexOf(0, nameOff);
    const name = strtab.subarray(nameOff, nul === -1 ? strtab.length : nul).toString("utf-8");
    if (name === "__llvm_covmap" || name === "__llvm_covfun" || name === "__llvm_prf_names") {
      sections.set(name, buf.subarray(secOff, secOff + secSize));
    }
  }
  return sections;
}

function extractMachO64Sections(buf: Buffer): Map<string, Buffer> | undefined {
  if (buf.length < 32) return undefined;
  const magic = buf.readUInt32LE(0);
  // MH_MAGIC_64 = 0xfeedfacf
  if (magic !== 0xfeedfacf) return undefined;
  const ncmds = buf.readUInt32LE(16);
  let off = 32;
  const sections = new Map<string, Buffer>();

  for (let c = 0; c < ncmds && off + 8 <= buf.length; c++) {
    const cmd = buf.readUInt32LE(off);
    const cmdsize = buf.readUInt32LE(off + 4);
    if (cmdsize < 8 || off + cmdsize > buf.length) break;
    // LC_SEGMENT_64 = 0x19
    if (cmd === 0x19 && cmdsize >= 72) {
      const nsects = buf.readUInt32LE(off + 64);
      let sOff = off + 72;
      for (let s = 0; s < nsects && sOff + 80 <= off + cmdsize; s++) {
        const sectNameRaw = buf.subarray(sOff, sOff + 16);
        const nul = sectNameRaw.indexOf(0);
        const sectName = sectNameRaw.subarray(0, nul === -1 ? 16 : nul).toString("utf-8");
        const size = Number(buf.readBigUInt64LE(sOff + 40));
        const fileOff = buf.readUInt32LE(sOff + 48);
        if (
          (sectName === "__llvm_covmap" ||
            sectName === "__llvm_covfun" ||
            sectName === "__llvm_prf_names") &&
          fileOff + size <= buf.length
        ) {
          sections.set(sectName, buf.subarray(fileOff, fileOff + size));
        }
        sOff += 80;
      }
    }
    off += cmdsize;
  }
  return sections;
}

function toRepoRel(
  rawFile: string,
  compDir: string | undefined,
  absGit: string,
  realGit: string,
): string | undefined {
  const candidate = NodePath.isAbsolute(rawFile)
    ? NodePath.resolve(rawFile)
    : compDir
      ? NodePath.resolve(compDir, rawFile)
      : NodePath.resolve(absGit, rawFile);
  let resolved = candidate;
  try {
    if (NodeFS.existsSync(candidate)) resolved = NodeFS.realpathSync(candidate);
  } catch {
    // keep lexical path
  }
  for (const root of [realGit, absGit]) {
    const rel = NodePath.relative(root, resolved).replaceAll("\\", "/");
    if (rel && rel !== "." && !rel.startsWith("..") && !NodePath.isAbsolute(rel)) {
      return rel;
    }
  }
  return undefined;
}

function parseCovmapFilenames(covmap: Buffer): Map<bigint, { files: string[]; version: number }> {
  const byHash = new Map<bigint, { files: string[]; version: number }>();
  let off = 0;
  while (off + 16 <= covmap.length) {
    const nRecords = covmap.readUInt32LE(off);
    const filenamesSize = covmap.readUInt32LE(off + 4);
    const covSize = covmap.readUInt32LE(off + 8);
    const version = covmap.readUInt32LE(off + 12);
    off += 16;
    // Skip legacy v1-v3 embedded function records if present
    if (nRecords > 0) return byHash;
    if (off + filenamesSize > covmap.length) break;
    const fnBytes = covmap.subarray(off, off + filenamesSize);
    off = align8(off + filenamesSize + covSize);

    const fhash = llvmMd5U64(fnBytes);
    const numF = readUleb128(fnBytes, 0);
    if (!numF) continue;
    const uncomp = readUleb128(fnBytes, numF.next);
    if (!uncomp) continue;
    const comp = readUleb128(fnBytes, uncomp.next);
    if (!comp) continue;

    let data: Buffer;
    try {
      if (comp.value > 0) {
        if (comp.next + comp.value > fnBytes.length) continue;
        data = NodeZlib.inflateSync(fnBytes.subarray(comp.next, comp.next + comp.value));
      } else {
        if (comp.next + uncomp.value > fnBytes.length) continue;
        data = fnBytes.subarray(comp.next, comp.next + uncomp.value);
      }
    } catch {
      continue;
    }

    const files: string[] = [];
    let dOff = 0;
    for (let i = 0; i < numF.value && dOff < data.length; i++) {
      const sLen = readUleb128(data, dOff);
      if (!sLen || sLen.next + sLen.value > data.length) break;
      files.push(data.subarray(sLen.next, sLen.next + sLen.value).toString("utf-8"));
      dOff = sLen.next + sLen.value;
    }
    byHash.set(fhash, { files, version });
  }
  return byHash;
}

/**
 * Parse `__llvm_covmap` and `__llvm_covfun` from a compiled Rust test binary once.
 * Returns `undefined` when sections are absent or unreadable so callers fail open.
 */
export function loadBinaryCoverageIndex(
  binaryPath: string,
  gitRoot: string,
): BinaryCoverageIndex | undefined {
  let buf: Buffer;
  try {
    buf = NodeFS.readFileSync(binaryPath);
  } catch {
    return undefined;
  }

  const sections = extractElf64Sections(buf) ?? extractMachO64Sections(buf);
  if (!sections) return undefined;
  const covmap = sections.get("__llvm_covmap");
  const covfun = sections.get("__llvm_covfun");
  if (!covmap || !covfun || covmap.length === 0 || covfun.length === 0) return undefined;

  const absGit = NodePath.resolve(gitRoot);
  let realGit = absGit;
  try {
    if (NodeFS.existsSync(absGit)) realGit = NodeFS.realpathSync(absGit);
  } catch {
    // keep lexical gitRoot
  }

  const filenameTables = parseCovmapFilenames(covmap);
  if (filenameTables.size === 0) return undefined;

  // Pre-resolve every filename table's entries to repo-relative `.rs` paths ONCE per table
  // instead of repeating fs.existsSync/realpathSync across tens of thousands of covfun records.
  const resolvedTables = new Map<bigint, (string | undefined)[]>();
  for (const [fhash, table] of filenameTables.entries()) {
    if (table.files.length === 0) continue;
    let compDir: string | undefined;
    const firstEntry = table.files[0];
    if (table.version >= 5 && firstEntry && NodePath.isAbsolute(firstEntry)) {
      try {
        if (NodeFS.existsSync(firstEntry) && NodeFS.statSync(firstEntry).isDirectory()) {
          compDir = firstEntry;
        }
      } catch {
        // ignore stat errors
      }
    }
    const resolved = table.files.map((rawFile) => {
      if (!rawFile?.endsWith(".rs")) return undefined;
      const rel = toRepoRel(rawFile, compDir, absGit, realGit);
      return rel?.endsWith(".rs") ? rel : undefined;
    });
    resolvedTables.set(fhash, resolved);
  }

  const filesByNameRef = new Map<bigint, string[]>();
  let off = 0;
  while (off + 28 <= covfun.length) {
    const nameRef = covfun.readBigUInt64LE(off);
    const dataSize = covfun.readUInt32LE(off + 8);
    // funcHash at off + 12 (8 bytes)
    const filenamesRef = covfun.readBigUInt64LE(off + 20);
    const dataStart = off + 28;
    const dataEnd = dataStart + dataSize;
    if (dataEnd > covfun.length) break;
    off = align8(dataEnd);

    const resolvedFiles = resolvedTables.get(filenamesRef);
    if (!resolvedFiles || resolvedFiles.length === 0) continue;

    const data = covfun.subarray(dataStart, dataEnd);
    const numFids = readUleb128(data, 0);
    if (!numFids) continue;

    let dOff = numFids.next;
    let repoFiles: Set<string> | undefined;
    for (let i = 0; i < numFids.value; i++) {
      const fid = readUleb128(data, dOff);
      if (!fid) break;
      dOff = fid.next;
      const rel = resolvedFiles[fid.value];
      if (rel) {
        if (!repoFiles) repoFiles = new Set<string>(filesByNameRef.get(nameRef) ?? []);
        repoFiles.add(rel);
      }
    }
    if (repoFiles && repoFiles.size > 0) {
      filesByNameRef.set(nameRef, [...repoFiles].sort());
    }
  }

  if (filesByNameRef.size === 0) return undefined;

  // Pre-decode `__llvm_prf_names` once per binary, keeping only names for repo functions in
  // `filesByNameRef`, so per-test `.profraw` parsing never re-decompresses/hashes 100k+ std names.
  const prfNames = sections.get("__llvm_prf_names");
  const namesByRef =
    prfNames && prfNames.length > 0 ? decodeProfrawNames(prfNames, filesByNameRef) : undefined;

  return { filesByNameRef, namesByRef };
}

interface ProfrawLayout {
  headerBytes: number;
  binaryIdsSize: number;
  numData: number;
  dataRecordSize: number;
  numCountersOffsetInData: number;
  paddingBeforeCounters: number;
  numCounters: number;
  paddingAfterCounters: number;
  numBitmapBytes: number;
  paddingAfterBitmapBytes: number;
  numVTables: number;
  vNamesSize: number;
  namesSize: number;
  countersDelta: bigint;
  countersOffset: number;
  namesOffset: number;
  dataOffset: number;
}

function parseProfrawLayout(buf: Buffer): ProfrawLayout | undefined {
  if (buf.length < 128) return undefined;
  const magic = buf.readBigUInt64LE(0);
  if (magic !== PROFRAW_MAGIC_64) return undefined;
  const rawVersion = buf.readBigUInt64LE(8);
  const version = Number(rawVersion & VERSION_MASK);

  // LLVM raw profile versions 8, 9, 10, 11:
  // v8:  11 u64 header (88 bytes),  Data record = 56 bytes (NumCounters @ 40)
  // v9:  14 u64 header (112 bytes), Data record = 64 bytes (NumCounters @ 48)
  // v10: 16 u64 header (128 bytes), Data record = 64 bytes (NumCounters @ 48)
  // v11: 19 u64 header (152 bytes), Data record = 72 bytes (NumCounters @ 56)
  let headerBytes = 0;
  let binaryIdsSize = 0;
  let numData = 0;
  let paddingBeforeCounters = 0;
  let numCounters = 0;
  let paddingAfterCounters = 0;
  let numBitmapBytes = 0;
  let paddingAfterBitmapBytes = 0;
  let numVTables = 0;
  let vNamesSize = 0;
  let namesSize = 0;
  let countersDelta = 0n;
  let dataRecordSize = 0;
  let numCountersOffsetInData = 0;

  if (version === 11 && buf.length >= 152) {
    headerBytes = 152;
    binaryIdsSize = Number(buf.readBigUInt64LE(16));
    numData = Number(buf.readBigUInt64LE(24));
    paddingBeforeCounters = Number(buf.readBigUInt64LE(32));
    numCounters = Number(buf.readBigUInt64LE(40));
    paddingAfterCounters = Number(buf.readBigUInt64LE(48));
    numBitmapBytes = Number(buf.readBigUInt64LE(56));
    paddingAfterBitmapBytes = Number(buf.readBigUInt64LE(64));
    numVTables = Number(buf.readBigUInt64LE(72));
    vNamesSize = Number(buf.readBigUInt64LE(80));
    // [11] = paddingAfterVTables? (offset 88)
    namesSize = Number(buf.readBigUInt64LE(96));
    countersDelta = buf.readBigInt64LE(104);
    dataRecordSize = 72;
    numCountersOffsetInData = 56;
  } else if (version === 10 && buf.length >= 128) {
    headerBytes = 128;
    binaryIdsSize = Number(buf.readBigUInt64LE(16));
    numData = Number(buf.readBigUInt64LE(24));
    paddingBeforeCounters = Number(buf.readBigUInt64LE(32));
    numCounters = Number(buf.readBigUInt64LE(40));
    paddingAfterCounters = Number(buf.readBigUInt64LE(48));
    numBitmapBytes = Number(buf.readBigUInt64LE(56));
    paddingAfterBitmapBytes = Number(buf.readBigUInt64LE(64));
    namesSize = Number(buf.readBigUInt64LE(72));
    countersDelta = buf.readBigInt64LE(80);
    numVTables = Number(buf.readBigUInt64LE(104));
    vNamesSize = Number(buf.readBigUInt64LE(112));
    dataRecordSize = 64;
    numCountersOffsetInData = 48;
  } else if (version === 9 && buf.length >= 112) {
    headerBytes = 112;
    binaryIdsSize = Number(buf.readBigUInt64LE(16));
    numData = Number(buf.readBigUInt64LE(24));
    paddingBeforeCounters = Number(buf.readBigUInt64LE(32));
    numCounters = Number(buf.readBigUInt64LE(40));
    paddingAfterCounters = Number(buf.readBigUInt64LE(48));
    numBitmapBytes = Number(buf.readBigUInt64LE(56));
    paddingAfterBitmapBytes = Number(buf.readBigUInt64LE(64));
    namesSize = Number(buf.readBigUInt64LE(72));
    countersDelta = buf.readBigInt64LE(80);
    dataRecordSize = 64;
    numCountersOffsetInData = 48;
  } else if (version === 8 && buf.length >= 88) {
    headerBytes = 88;
    binaryIdsSize = Number(buf.readBigUInt64LE(16));
    numData = Number(buf.readBigUInt64LE(24));
    paddingBeforeCounters = Number(buf.readBigUInt64LE(32));
    numCounters = Number(buf.readBigUInt64LE(40));
    paddingAfterCounters = Number(buf.readBigUInt64LE(48));
    namesSize = Number(buf.readBigUInt64LE(56));
    countersDelta = buf.readBigInt64LE(64);
    dataRecordSize = 56;
    numCountersOffsetInData = 40;
  } else {
    return undefined;
  }

  if (
    binaryIdsSize < 0 ||
    numData < 0 ||
    numCounters < 0 ||
    namesSize < 0 ||
    paddingBeforeCounters < 0 ||
    paddingAfterCounters < 0 ||
    numBitmapBytes < 0 ||
    paddingAfterBitmapBytes < 0
  ) {
    return undefined;
  }

  const dataOffset = headerBytes + binaryIdsSize;
  const countersOffset = dataOffset + numData * dataRecordSize + paddingBeforeCounters;
  const bitmapOffset = countersOffset + numCounters * 8 + paddingAfterCounters;
  const afterBitmap = bitmapOffset + numBitmapBytes + paddingAfterBitmapBytes;

  // In v10/v11 with vtables, vtable data sits between bitmap and names (or after names);
  // validate that names slice fits cleanly inside buffer.
  const vtableBytes = numVTables * 24 + vNamesSize;
  const namesOffset =
    afterBitmap + vtableBytes + namesSize <= buf.length && vtableBytes > 0
      ? afterBitmap + vtableBytes
      : afterBitmap;

  if (
    countersOffset + numCounters * 8 > buf.length ||
    namesOffset + namesSize > buf.length ||
    namesOffset < countersOffset
  ) {
    return undefined;
  }

  return {
    headerBytes,
    binaryIdsSize,
    numData,
    dataRecordSize,
    numCountersOffsetInData,
    paddingBeforeCounters,
    numCounters,
    paddingAfterCounters,
    numBitmapBytes,
    paddingAfterBitmapBytes,
    numVTables,
    vNamesSize,
    namesSize,
    countersDelta,
    countersOffset,
    namesOffset,
    dataOffset,
  };
}

function decodeProfrawNames(
  namesBuf: Buffer,
  filterRefs?: ReadonlyMap<bigint, unknown>,
): Map<bigint, string> {
  const byRef = new Map<bigint, string>();
  let off = 0;
  while (off < namesBuf.length) {
    const ulen = readUleb128(namesBuf, off);
    if (!ulen) break;
    const clen = readUleb128(namesBuf, ulen.next);
    if (!clen) break;

    let chunk: Buffer;
    if (clen.value === 0) {
      if (clen.next + ulen.value > namesBuf.length) break;
      chunk = namesBuf.subarray(clen.next, clen.next + ulen.value);
      off = clen.next + ulen.value;
    } else {
      if (clen.next + clen.value > namesBuf.length) break;
      try {
        chunk = NodeZlib.inflateSync(namesBuf.subarray(clen.next, clen.next + clen.value));
      } catch {
        break;
      }
      off = clen.next + clen.value;
    }

    // Names are delimited by 0x01
    let start = 0;
    for (let i = 0; i <= chunk.length; i++) {
      if (i === chunk.length || chunk[i] === 0x01) {
        if (i > start) {
          const slice = chunk.subarray(start, i);
          const ref = llvmMd5U64(slice);
          if (!filterRefs || filterRefs.has(ref)) {
            byRef.set(ref, slice.toString("utf-8"));
          }
        }
        start = i + 1;
      }
    }
  }
  return byRef;
}

/**
 * Parse a single `.profraw` file written by an instrumented Rust test binary and return all
 * executed functions (counter > 0) mapped to their repo-relative `.rs` source files.
 * Returns `undefined` if the profile cannot be parsed or verified so callers fail open.
 */
export function parseExecutedRustFunctions(
  profrawPath: string,
  index: BinaryCoverageIndex,
): ExecutedRustFunction[] | undefined {
  let buf: Buffer;
  try {
    buf = NodeFS.readFileSync(profrawPath);
  } catch {
    return undefined;
  }

  const layout = parseProfrawLayout(buf);
  if (!layout) return undefined;

  let namesByRef = index.namesByRef;
  if (!namesByRef) {
    const namesBuf = buf.subarray(layout.namesOffset, layout.namesOffset + layout.namesSize);
    namesByRef = decodeProfrawNames(namesBuf, index.filesByNameRef);
    if (layout.namesSize > 0 && namesByRef.size === 0 && index.filesByNameRef.size > 0) {
      // Fall back to unfiltered decode so empty repo match still validates non-corrupt names section
      const allNames = decodeProfrawNames(namesBuf);
      if (allNames.size === 0) return undefined;
      namesByRef = allNames;
    }
    index.namesByRef = namesByRef;
  }

  const executed: ExecutedRustFunction[] = [];
  const dataSizeBig = BigInt(layout.dataRecordSize);

  for (let i = 0; i < layout.numData; i++) {
    const recOff = layout.dataOffset + i * layout.dataRecordSize;
    const nameRef = buf.readBigUInt64LE(recOff);
    const counterPtr = buf.readBigInt64LE(recOff + 16);
    const numCnts = buf.readUInt32LE(recOff + layout.numCountersOffsetInData);
    if (numCnts === 0) continue;

    // LLVM raw profile relative counter offset:
    // counterByteOffset = counterPtr - countersDelta + i * sizeof(ProfData)
    const relBytes = counterPtr - layout.countersDelta + BigInt(i) * dataSizeBig;
    if (relBytes < 0n || relBytes % 8n !== 0n) return undefined;
    const startIdx = Number(relBytes / 8n);
    if (startIdx < 0 || startIdx + numCnts > layout.numCounters) return undefined;

    const files = index.filesByNameRef.get(nameRef);
    if (!files || files.length === 0) continue;

    let hit = false;
    for (let k = 0; k < numCnts; k++) {
      const cnt = buf.readBigUInt64LE(layout.countersOffset + (startIdx + k) * 8);
      if (cnt > 0n) {
        hit = true;
        break;
      }
    }
    if (!hit) continue;

    const mangledName = namesByRef.get(nameRef) ?? `ref:${nameRef.toString(16)}`;
    executed.push({ nameRef, mangledName, files });
  }

  return executed;
}

function skipV0Disambiguator(s: string, pos: number): number | undefined {
  // `s<base62>_` where `<base62>` can be a 64-bit crate hash (many base62 digits)
  if (s[pos] !== "s") return pos;
  let i = pos + 1;
  while (i < s.length && s[i] !== "_") {
    const ch = s.charCodeAt(i);
    const isB62 = (ch >= 48 && ch <= 57) || (ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90);
    if (!isB62) return undefined;
    i++;
  }
  return i < s.length && s[i] === "_" ? i + 1 : undefined;
}

function parseV0Base62(s: string, pos: number): { value: number; next: number } | undefined {
  if (pos >= s.length) return undefined;
  if (s[pos] === "_") return { value: 0, next: pos + 1 };
  let val = 0;
  let i = pos;
  while (i < s.length && s[i] !== "_") {
    const ch = s.charCodeAt(i);
    let digit = -1;
    if (ch >= 48 && ch <= 57) digit = ch - 48;
    else if (ch >= 97 && ch <= 122) digit = ch - 97 + 10;
    else if (ch >= 65 && ch <= 90) digit = ch - 65 + 36;
    else return undefined;
    val = val * 62 + digit;
    if (val > 1_000_000) return undefined;
    i++;
  }
  if (i >= s.length || s[i] !== "_") return undefined;
  return { value: val + 1, next: i + 1 };
}

function parseV0Ident(s: string, pos: number): { ident: string; next: number } | undefined {
  const afterDisamb = skipV0Disambiguator(s, pos);
  if (afterDisamb === undefined) return undefined;
  let i = afterDisamb;
  // Optional punycode prefix `u` (fail open on punycode identifiers)
  if (s[i] === "u") return undefined;
  let lenStr = "";
  while (i < s.length) {
    const ch = s[i] ?? "";
    if (ch < "0" || ch > "9") break;
    lenStr += ch;
    i++;
  }
  if (!lenStr) return undefined;
  const len = Number(lenStr);
  if (!Number.isFinite(len) || len < 0) return undefined;
  if (s[i] === "_") i++;
  if (i + len > s.length) return undefined;
  return { ident: s.slice(i, i + len), next: i + len };
}

/**
 * Minimal RFC 2603 Rust v0 `<path>` parser. Strictly stops at generic argument lists (`I <path>
 * <generic-args> E`) so type/closure arguments are NEVER misattributed as the executed function.
 * Returns `undefined` on any unhandled construct (`X` trait impls, complex types, punycode) so
 * callers emit `<unmapped:...>` and fail open on any AST edit to the source file.
 */
function parseRustV0Path(
  mangled: string,
  baseOffset: number,
  pos: number,
  depth = 0,
): { segments: string[]; isClosure: boolean; next: number } | undefined {
  if (depth > 32 || pos >= mangled.length) return undefined;
  const tag = mangled[pos];

  if (tag === "C") {
    const id = parseV0Ident(mangled, pos + 1);
    if (!id) return undefined;
    return { segments: id.ident ? [id.ident] : [], isClosure: false, next: id.next };
  }

  if (tag === "N") {
    const ns = mangled[pos + 1];
    if (!ns) return undefined;
    const parent = parseRustV0Path(mangled, baseOffset, pos + 2, depth + 1);
    if (!parent) return undefined;
    const id = parseV0Ident(mangled, parent.next);
    if (!id) return undefined;
    const isClosure = parent.isClosure || ns === "C";
    const segments = id.ident ? [...parent.segments, id.ident] : [...parent.segments];
    return { segments, isClosure, next: id.next };
  }

  if (tag === "I") {
    // Generic instantiation `I <path> <generic-arg>* E`: extract ONLY the instantiated `<path>`,
    // never the type/fn/closure generic arguments that follow it.
    const inner = parseRustV0Path(mangled, baseOffset, pos + 1, depth + 1);
    if (!inner) return undefined;
    return { segments: inner.segments, isClosure: inner.isClosure, next: mangled.length };
  }

  if (tag === "M") {
    // Inherent impl `M <impl-path> <type>`: skip optional disambiguator + impl-path, then decode
    // simple non-generic nominal `<type>` paths (`C`/`N`/`B`); fail open on generic/complex types.
    const cur = skipV0Disambiguator(mangled, pos + 1);
    if (cur === undefined) return undefined;
    const implParent = parseRustV0Path(mangled, baseOffset, cur, depth + 1);
    if (!implParent) return undefined;
    const typeTag = mangled[implParent.next];
    if (typeTag === "C" || typeTag === "N" || typeTag === "B") {
      return parseRustV0Path(mangled, baseOffset, implParent.next, depth + 1);
    }
    return undefined;
  }

  if (tag === "B") {
    const ref = parseV0Base62(mangled, pos + 1);
    if (!ref) return undefined;
    const target = baseOffset + ref.value;
    if (target >= pos || target < baseOffset) return undefined;
    const resolved = parseRustV0Path(mangled, baseOffset, target, depth + 1);
    if (!resolved) return undefined;
    return { segments: resolved.segments, isClosure: resolved.isClosure, next: ref.next };
  }

  return undefined;
}

/**
 * Extract identifier segments from a Rust v0 (`_R...`) or legacy (`_ZN...E`) mangled symbol.
 * Used to match executed runtime symbols to `RustAstHasher`'s `fileHashes[rel].functions` keys.
 */
export function extractRustSymbolSegments(mangled: string): {
  segments: string[];
  isClosure: boolean;
} {
  const segments: string[] = [];
  let isClosure = false;

  // Legacy Rust mangling: _ZN<len><ident>...17h<16hex>E
  if (mangled.startsWith("_ZN") || mangled.startsWith("ZN")) {
    let i = mangled.startsWith("_ZN") ? 3 : 2;
    while (i < mangled.length && mangled[i] !== "E") {
      let lenStr = "";
      while (i < mangled.length) {
        const ch = mangled[i] ?? "";
        if (ch < "0" || ch > "9") break;
        lenStr += ch;
        i++;
      }
      if (!lenStr) break;
      const len = Number(lenStr);
      if (!Number.isFinite(len) || i + len > mangled.length) break;
      const seg = mangled.slice(i, i + len);
      i += len;
      if (/^17h[0-9a-f]{16}$/.test(seg) || /^h[0-9a-f]{16}$/.test(seg)) break;
      if (seg.includes("closure")) isClosure = true;
      else segments.push(seg);
    }
    return { segments, isClosure };
  }

  // Rust v0 mangling: _R... (strict RFC 2603 path grammar so generic args never pollute segments)
  if (mangled.startsWith("_R") || mangled.startsWith("R")) {
    const baseOffset = mangled.startsWith("_R") ? 2 : 1;
    const parsed = parseRustV0Path(mangled, baseOffset, baseOffset);
    if (!parsed) {
      return { segments: [], isClosure: false };
    }
    return { segments: parsed.segments, isClosure: parsed.isClosure };
  }

  // Plain / unmangled name
  if (mangled.includes("::")) {
    return {
      segments: mangled.split("::").filter(Boolean),
      isClosure: mangled.includes("closure"),
    };
  }
  return { segments: mangled ? [mangled] : [], isClosure: false };
}

/**
 * Map executed Rust functions from `.profraw` + `__llvm_covfun` to canonical
 * `<relPath>::<symbol>` edges matching `fileHashes[relPath].functions`.
 *
 * Fail-open guarantee: when an executed symbol in `relPath` cannot be matched to a known
 * key in `fileHashes[relPath].functions` (e.g. a macro-generated method, blanket trait impl,
 * or anonymous closure), emits `${relPath}::<unmapped:${mangled}>` which `selector.ts`
 * treats as full-AST-sensitive whenever `relPath` changes.
 */
export function mapExecutedFunctionsToEdges(
  executed: readonly ExecutedRustFunction[],
  fileHashes: Readonly<Record<string, FileHashes>>,
): { modules: Set<string>; functions: Set<string> } {
  const modules = new Set<string>();
  const functions = new Set<string>();

  for (const fn of executed) {
    const { segments, isClosure } = extractRustSymbolSegments(fn.mangledName);
    for (const rel of fn.files) {
      const fh = Object.hasOwn(fileHashes, rel) ? fileHashes[rel] : undefined;
      if (!fh) continue;
      modules.add(rel);

      let matched = false;
      if (segments.length > 0) {
        // Try longest suffix matches first (`mod::Struct::method`, `Struct::method`, `fn_name`)
        for (let start = 0; start < segments.length; start++) {
          const cand = segments.slice(start).join("::");
          if (Object.hasOwn(fh.functions, cand)) {
            functions.add(`${rel}::${cand}`);
            matched = true;
            break;
          }
        }
        // For closures, also try matching the enclosing function (dropping trailing non-fn segments)
        if (!matched && isClosure) {
          for (let end = segments.length - 1; end >= 1; end--) {
            for (let start = 0; start < end; start++) {
              const cand = segments.slice(start, end).join("::");
              if (Object.hasOwn(fh.functions, cand)) {
                functions.add(`${rel}::${cand}`);
                matched = true;
                break;
              }
            }
            if (matched) break;
          }
        }
      }

      if (!matched) {
        // Unmapped symbol -> selector.ts fails open on any AST edit to `rel`
        functions.add(`${rel}::<unmapped:${fn.mangledName.slice(0, 64)}>`);
      }
    }
  }

  return { modules, functions };
}
