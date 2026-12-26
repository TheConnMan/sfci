import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import type { DependencyGraph, GraphStorePort } from "../../domain/types.ts";

export class JsonGraphStore implements GraphStorePort {
  load(path: string): DependencyGraph | undefined {
    if (!NodeFS.existsSync(path)) return undefined;
    const raw = NodeFS.readFileSync(path, "utf-8");
    const parsed = JSON.parse(raw) as DependencyGraph;
    if (parsed.version !== 2) {
      throw new Error(`Unsupported sfci graph version: ${String((parsed as { version?: unknown }).version)}`);
    }
    return parsed;
  }

  save(path: string, graph: DependencyGraph): void {
    NodeFS.mkdirSync(NodePath.dirname(path), { recursive: true });
    NodeFS.writeFileSync(path, `${JSON.stringify(graph, null, 2)}\n`, "utf-8");
  }
}
