// Runs every fixture generator; with --check, fails if any fixture changed. Python generators run
// through `uv run`.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = fileURLToPath(new URL("../..", import.meta.url));
const skipped = new Set(["reference.mjs", "regenerate.mjs", "reference.py"]);
const generators = readdirSync(here)
  .filter((name) => /\.(mjs|py)$/.test(name) && !skipped.has(name))
  .sort();

// pysodium loads libsodium dynamically, and the shell npm uses on macOS drops DYLD_* variables, so
// fall back to the Homebrew library directories.
const pythonEnv = { ...process.env };
if (process.platform === "darwin") {
  const fallback = [process.env.DYLD_FALLBACK_LIBRARY_PATH, "/opt/homebrew/lib", "/usr/local/lib"];
  pythonEnv.DYLD_FALLBACK_LIBRARY_PATH = fallback.filter(Boolean).join(":");
}

function run(command, args, cwd, env = process.env) {
  const result = spawnSync(command, args, { cwd, env, stdio: "inherit" });
  if (result.error) {
    throw result.error;
  }
  return result.status ?? 1;
}

for (const generator of generators) {
  const status = generator.endsWith(".py")
    ? run("uv", ["run", "--locked", "python", generator, "--write"], here, pythonEnv)
    : run(process.execPath, [generator, "--write"], here);
  if (status !== 0) {
    process.exit(1);
  }
}

if (process.argv.includes("--check")) {
  process.exit(run("git", ["diff", "--exit-code", "--stat", "--", "fixtures"], root));
}
