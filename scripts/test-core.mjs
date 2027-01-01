// Keep the focused suite portable. Cargo owns the cache key and the test
// selection. A bare checkout can run this file without installing JS packages.
import { execFileSync, spawnSync } from "node:child_process";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const config = join(root, "scripts", "cargo-output.toml");
const metadata = JSON.parse(execFileSync("cargo", [
  "metadata", "--format-version", "1", "--no-deps", "--frozen", "--config", config,
], { cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }));

const suffix = relative(metadata.workspace_root, metadata.build_directory);
if (!/^ep-ci(?:[\\/][0-9a-f]+)+$/.test(suffix)) {
  throw new Error("Cargo did not resolve a workspace-specific build directory");
}
const directory = resolve(metadata.target_directory, suffix);
const result = spawnSync("cargo", ["test-core"], {
  cwd: root,
  stdio: "inherit",
  env: {
    ...process.env,
    CARGO_TARGET_DIR: directory,
    CARGO_BUILD_BUILD_DIR: directory,
    CARGO_BUILD_TARGET: process.env.CARGO_BUILD_TARGET || "host-tuple",
  },
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
