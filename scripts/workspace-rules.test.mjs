import assert from "node:assert/strict";
import { test } from "node:test";
import { checkSource, checkWorkspace } from "./workspace-rules.mjs";

function workspace(edges) {
  const packages = Object.entries({ agentosd: [], ...edges }).map(([id, deps]) => ({
    id,
    name: "egopulse-" + id,
    dependencies: deps.map((d) => typeof d === "string" ? { name: "egopulse-" + d } : d)
  }));
  return { packages, workspace_members: packages.map((p) => p.id) };
}

test("daemon composes owners and independent fixtures may link them for tests", () => {
  const graph = workspace({
    agentosd: ["artifact-authority", "verification-authority", "cognition-runtime"],
    "artifact-authority": [{ name: "rusqlite" }],
    "verification-authority": [{ name: "egopulse-cognition-runtime", kind: "dev" }],
    "cognition-runtime": [], "local-read-model": [{ name: "rusqlite" }]
  });
  assert.equal(checkWorkspace(graph), 5);
});

test("renamed, optional, target-specific and build dependencies still count", () => {
  for (const kind of [null, "build"]) {
    const graph = workspace({
      "verification-authority": [{ name: "egopulse-artifact-authority", rename: "other",
        optional: true, target: "cfg(unix)", kind }],
      "artifact-authority": []
    });
    assert.throws(() => checkWorkspace(graph), /verification-authority -> egopulse-artifact-authority/);
  }
  assert.throws(() => checkWorkspace(workspace({
    "client-kernel": [{ name: "rusqlite", rename: "storage" }]
  })), /SQLite/);
});

test("clients cannot reach a native adapter through an intermediate crate", () => {
  assert.throws(() => checkWorkspace(workspace({
    cli: ["helper"], helper: ["codex-adapter"], "codex-adapter": []
  })), /cli -> egopulse-helper -> egopulse-codex-adapter/);
  for (const [from, to] of [["cli", "tui"], ["local-api", "local-ide-control"],
    ["client-kernel", "agentosd"], ["domain-contracts", "client-kernel"],
    ["opencode-adapter", "acp-test-peer"]]) {
    assert.throws(() => checkWorkspace(workspace({ [from]: [to], [to]: [] })), /Invalid dependency/);
  }
});

test("the durable Adapter Edge owns receipts, concrete drivers do not gain a database", () => {
  const deps = [{ name: "rusqlite_migration" }];
  checkWorkspace(workspace({ "harness-adapter": deps, "codex-adapter": ["harness-adapter"] }));
  for (const name of ["codex-adapter", "unreviewed-authority"]) {
    assert.throws(() => checkWorkspace(workspace({ [name]: deps })), /SQLite/);
  }
});

test("retain existing source boundaries, including narrow owner exceptions", () => {
  for (const [path, term] of [
    ["crates/domain-contracts/Cargo.toml", "LangGraph"],
    ["workers/probe/worker.py", "rusqlite"],
    ["apps/tui/src/main.rs", "unsafe {"],
    ["apps/cli/src/main.rs", "task_authority::store"],
    ["crates/other/src/lib.rs", "policy-decision-authority.sqlcipher"],
    ["packages/test/index.ts", "collaboration_control::store"],
    ["crates/harness-adapter/src/lib.rs", "turn/start"]
  ]) assert.throws(() => checkSource(path, term), { name: "Error" });
  checkSource("crates/local-ipc-platform/src/lib.rs", "unsafe impl");
  checkSource("crates/codex-adapter/src/lib.rs", "turn/start");
  checkSource("crates/policy-decision-authority/src/lib.rs", "policy_decision_authority::store");
});

test("checkers delegate protocol work and runtime commands use configured paths", () => {
  const checker = "apps/agentosd/src/verification_repository.rs";
  assert.throws(() => checkSource(checker, "use egopulse_codex_adapter::Driver;"), /review port/);
  checkSource(checker, "use egopulse_harness_adapter::Driver;");
  checkSource("apps/agentosd/src/verification_harness/codex.rs", "use egopulse_codex_adapter::Driver;");
  for (const literal of ['"uv"', '"python3.14"', 'r"C:\\Python\\python.exe"']) {
    assert.throws(() => checkSource(checker, "Command::new(" + literal + ")"), /Python launcher/);
  }
  checkSource(checker, "Command::new(config.worker_executable)");
  checkSource("apps/agentosd/tests/fixtures.rs", 'Command::new("python")');
});
