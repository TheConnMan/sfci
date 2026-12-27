// Wrapper for the vueuse replay in replay.py. The sfci runner injects its
// vitest-setup.ts (inside this repo) as a setupFile, but vueuse's jsdom unit
// project runs under Vite's fs restrictions, which deny files outside the
// vueuse workspace root. Loading vueuse's own config and widening
// server.fs.allow to cover both checkouts lets the setup file load. The
// checkout root comes from SFCI_OSS_WORK (same variable replay.py uses).
import NodePath from "node:path";
import { createRequire } from "node:module";
import NodeURL from "node:url";

const here = NodePath.dirname(NodeURL.fileURLToPath(import.meta.url));
const sfciRoot = NodePath.resolve(here, "../..");
const workBase = process.env["SFCI_OSS_WORK"] ?? "/tmp/sfci-oss-work";
const root = NodePath.join(workBase, "vueuse__vueuse");
const allow = [root, sfciRoot];

export default async function vueuseVitestConfig(env) {
  const req = createRequire(NodePath.join(root, "package.json"));
  const viteMod = await import(req.resolve("vite"));
  const loaded = await viteMod.loadConfigFromFile(
    env ?? { command: "serve", mode: "test" },
    NodePath.join(root, "vitest.config.ts"),
    root,
  );
  const base = loaded.config;
  const test = { ...(base.test ?? {}) };
  if (Array.isArray(test.projects)) {
    test.projects = test.projects.map((proj) =>
      proj && typeof proj === "object"
        ? { ...proj, server: { ...(proj.server ?? {}), fs: { allow } } }
        : proj,
    );
  }
  return { ...base, root, server: { fs: { allow } }, test };
}
