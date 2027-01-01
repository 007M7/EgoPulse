import { execFileSync } from "node:child_process";
import { checkSource, checkWorkspace } from "./workspace-rules.mjs";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const required = [
  "ARCHITECTURE.md",
  "apps/agentosd/Cargo.toml",
  "apps/cli/Cargo.toml",
  "apps/tui/Cargo.toml",
  "apps/desktop/package.json",
  "tools/acp-test-peer/Cargo.toml",
  "crates/domain-contracts/Cargo.toml",
  "crates/cognition-runtime/Cargo.toml",
  "crates/harness-adapter/Cargo.toml",
  "crates/codex-adapter/Cargo.toml",
  "crates/policy-decision-authority/Cargo.toml",
  "crates/local-ide-control/Cargo.toml",
  "crates/local-ipc-platform/Cargo.toml",
  "packages/native-harness/package.json",
  "workers/foundation-probe/pyproject.toml",
  "contracts/proto/egopulse/foundation/v1/health.proto"
];

const missing = required.filter((path) => !existsSync(path));
if (missing.length > 0) {
  throw new Error(`Missing foundation paths:\n${missing.join("\n")}`);
}

function filesUnder(root) {
  const result = [];
  for (const entry of readdirSync(root)) {
    const path = join(root, entry);
    if (["node_modules", "target", ".venv", "generated"].includes(entry)) continue;
    if (statSync(path).isDirectory()) result.push(...filesUnder(path));
    else result.push(path);
  }
  return result;
}

const metadata = JSON.parse(execFileSync(
  "cargo", ["metadata", "--format-version", "1", "--no-deps", "--offline", "--locked"],
  { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }
));
const count = checkWorkspace(metadata);

let scanned = 0;
for (const root of ["apps", "crates", "packages", "workers", "tools/acp-test-peer"]) {
  for (const file of filesUnder(root)) {
    if (!/\.(rs|toml|ts|tsx|js|mjs|py|json)$/.test(file)) continue;
    checkSource(relative(".", file).replaceAll("\\", "/"), readFileSync(file, "utf8"));
    scanned += 1;
  }
}
console.log("repository boundary check passed", { workspacePackages: count, sources: scanned });
