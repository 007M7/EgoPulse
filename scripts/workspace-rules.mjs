// Cargo metadata gives canonical package names even for renamed and inherited
// dependencies. Keep dev-only fixtures outside the production graph, but count
// optional, target-specific and build dependencies on every host.
const owner = (name) => name.endsWith("-authority") ||
  ["egopulse-cognition-runtime", "egopulse-local-ide-control"].includes(name);
const surface = (name) => ["egopulse-cli", "egopulse-tui", "egopulse-desktop"].includes(name);
const client = (name) => surface(name) || name.startsWith("egopulse-client-") ||
  ["egopulse-director-facade", "egopulse-local-api"].includes(name);
const concreteAdapter = (name) => name.endsWith("-adapter") && name !== "egopulse-harness-adapter";
const sqlite = new Set(["rusqlite", "rusqlite_migration", "libsqlite3-sys"]);
// The shared Adapter Edge persists delivery and reconciliation receipts.
// Native drivers do not own that store. A new name alone grants no storage.
const storagePackages = new Set([
  "egopulse-artifact-authority", "egopulse-cognition-runtime", "egopulse-founder-verdict-authority",
  "egopulse-local-ide-control", "egopulse-policy-decision-authority", "egopulse-verification-authority",
  "egopulse-harness-adapter", "egopulse-local-read-model"
]);

function disallowed(from, to) {
  if (from === "egopulse-domain-contracts") return true;
  if (surface(to) || to === "egopulse-agentosd" || to === "egopulse-acp-test-peer") return true;
  if (owner(to)) return from !== "egopulse-agentosd";
  if (concreteAdapter(to)) {
    return client(from) || owner(from) || from === "egopulse-harness-adapter";
  }
  return false;
}

export function checkWorkspace({ packages, workspace_members: members }) {
  const graph = new Map();
  for (const pkg of packages) {
    if (!members.includes(pkg.id)) continue;
    const deps = pkg.dependencies.filter((dep) => dep.kind !== "dev").map((dep) => dep.name);
    graph.set(pkg.name, deps);
    if (!storagePackages.has(pkg.name) && deps.some((d) => sqlite.has(d))) {
      throw new Error(pkg.name + " cannot own SQLite storage");
    }
  }
  if (graph.size !== members.length || !graph.has("egopulse-agentosd")) {
    throw new Error("Incomplete EgoPulse workspace metadata");
  }
  // Check full paths. A helper crate cannot hide a client-to-adapter edge.
  for (const start of graph.keys()) {
    const seen = new Set([start]);
    const queue = [[start]];
    for (const path of queue) {
      for (const next of graph.get(path.at(-1))) {
        if (!graph.has(next) || seen.has(next)) continue;
        const extended = [...path, next];
        if (disallowed(start, next)) throw new Error("Invalid dependency: " + extended.join(" -> "));
        seen.add(next);
        queue.push(extended);
      }
    }
  }
  return graph.size;
}

// The existing text checks also cover non-Rust consumers and storage names
// that are not Cargo dependencies. Read each source once per run.
const dbClients = ["apps/", "crates/local-api/", "crates/local-ipc-platform/",
  "crates/process-supervision/", "packages/", "workers/"];
const tasks = ["apps/", "crates/local-api/", "crates/local-ide-control/",
  "crates/process-supervision/", "packages/", "workers/"];
const collaboration = ["apps/", "crates/cognition-runtime/", "crates/local-api/",
  "crates/process-supervision/", "packages/", "workers/"];

export function checkSource(path, source) {
  const lower = source.toLowerCase();
  const within = (roots) => roots.some((root) => path.startsWith(root));
  function reject(terms, message) {
    const term = terms.find((value) => lower.includes(value));
    if (term) throw new Error(path + " " + message + ": " + term);
  }
  if (path.startsWith("crates/domain-contracts/") && /\.(rs|toml)$/.test(path)) {
    reject(["langchain", "langgraph", "qdrant", "tauri", "react"], "leaks framework term");
  }
  if (within(dbClients)) {
    reject(["rusqlite", "libsqlite3_sys", "bundled-sqlcipher"], "attempts to own an Authority database");
  }
  if (within(tasks)) {
    reject(["task-authority.sqlcipher", "task_authority::store"], "depends on Task storage");
  }
  if (within(collaboration)) {
    reject(["collaboration-control.sqlcipher", "collaboration_control::store"], "depends on Collaboration storage");
  }
  if (!path.startsWith("crates/policy-decision-authority/")) {
    reject(["policy-decision-authority.sqlcipher", "policy_decision_authority::store"], "depends on Policy storage");
  }
  if (!path.startsWith("crates/codex-adapter/")) {
    reject(["codex-app-server", "thread/start", "thread/read", "turn/start", "turn/interrupt"],
      "leaks Codex-private protocol term");
  }
  if (!path.endsWith(".rs")) return;
  if (!path.startsWith("crates/local-ipc-platform/") && /\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)/.test(source)) {
    throw new Error(path + " contains unsafe Rust outside crates/local-ipc-platform/");
  }
  if (/^apps\/agentosd\/src\/verification_repository(?:\.rs|\/)/.test(path) &&
      /\begopulse_(?!harness_)\w+_adapter\b/.test(source)) {
    throw new Error(path + " must use the review port instead of a native adapter");
  }
  if (/^(apps|crates)\/[^/]+\/src\//.test(path) &&
      /\bCommand\s*::\s*new\s*\(\s*(?:r#*)?"(?:[^"\n]*[\\/])?(?:uv|python(?:3(?:\.\d+)?)?)(?:\.exe)?"/i.test(source)) {
    throw new Error(path + " hardcodes a Python launcher in a runtime command");
  }
}
