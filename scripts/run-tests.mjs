// Cross-platform test runner (Windows npm uses cmd.exe, where the old
// POSIX `for f in test/*.test.js; do ... done` script cannot run, and
// cmd does not expand globs).
//
// Default: serial, run EVERY test file, then report all failures and
// exit non-zero if any file failed. (The old stop-at-first-failure
// behaviour meant one environment-sensitive perf threshold hid every
// later file's regressions; `--bail` restores it.)
// `--parallel`: one node --test invocation with an explicit file list.
// Extra positional args filter to those test files (by basename).
import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const only = args.filter((a) => !a.startsWith("--")).map((a) => basename(a));
let files = readdirSync(join(root, "test"))
  .filter((f) => f.endsWith(".test.js"))
  .sort()
  .map((f) => join(root, "test", f));
if (only.length) files = files.filter((f) => only.includes(basename(f)));
if (!files.length) { console.error("no test files found"); process.exit(1); }

if (args.includes("--parallel")) {
  const r = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit", cwd: root });
  process.exit(r.status ?? 1);
}
const bail = args.includes("--bail");
const failed = [];
for (const f of files) {
  const r = spawnSync(process.execPath, ["--test", f], { stdio: "inherit", cwd: root });
  if (r.status !== 0) {
    failed.push(basename(f));
    if (bail) break;
  }
}
if (failed.length) {
  console.error(`\nFAILED test files (${failed.length}/${files.length}): ${failed.join(", ")}`);
  process.exit(1);
}
console.log(`all ${files.length} test files passed`);
