#!/usr/bin/env node
// Cargo test runner that executes a wasm-bindgen-test binary inside workerd, the Cloudflare
// Workers runtime. `wasm-bindgen-test-runner` has no workerd mode, so this does what its
// Node mode does: generate the JS glue, hand every `__wbgt_*` export to the test context,
// and fail the process if any test fails.
//
// Cargo invokes it as: node workerd-test-runner.mjs <test.wasm> [filter]
// It is wired up by `mise run wasm:test:workerd`, which also puts the pinned `wasm-bindgen`
// and `workerd` binaries on PATH.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

// Flags a Worker that uses Keris needs. ML-DSA in WebCrypto is behind this one.
const COMPATIBILITY_DATE = "2026-12-01";
const COMPATIBILITY_FLAGS = ["webcrypto_modern_algorithms"];

const [wasmPath, ...rest] = process.argv.slice(2);
if (!wasmPath) {
  console.error("usage: workerd-test-runner.mjs <test.wasm> [filter]");
  process.exit(2);
}
const filters = rest.filter((arg) => !arg.startsWith("-"));

// A binary with no wasm-bindgen tests (a crate with no tests yet) is not a wasm-bindgen
// module at all, so look for tests before generating glue.
const all = WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(wasmPath)))
  .map((entry) => entry.name)
  .filter((name) => name.startsWith("__wbgt_"));
const tests = all.filter((name) => filters.length === 0 || filters.some((filter) => name.includes(filter)));
if (tests.length === 0) {
  console.log("no tests to run");
  process.exit(0);
}

const dir = mkdtempSync(join(tmpdir(), "keris-workerd-"));
try {
  execFileSync("wasm-bindgen", ["--target", "web", "--out-dir", dir, "--out-name", "tests", wasmPath], {
    stdio: ["ignore", "inherit", "inherit"],
  });

  writeFileSync(
    join(dir, "worker.mjs"),
    `import init, * as glue from "./tests.js";
import wasmModule from "./tests_bg.wasm";

const tests = ${JSON.stringify(tests)};
const filtered = ${all.length - tests.length};

export default {
  async test() {
    // The test context expects the globals a Node or browser host provides.
    const log = console.log.bind(console);
    globalThis.global = globalThis;
    // In a worker the context writes its report through this hook, one line at a time.
    globalThis.__wbg_test_output_writeln = (line) => log(line);
    globalThis.__wbgtest_og_console_log = log;
    globalThis.__wbgtest_og_console_error = console.error.bind(console);
    globalThis.__wbg_test_invoke = (f) => f();

    const exports = await init({ module_or_path: wasmModule });
    const cx = new glue.WasmBindgenTestContext(false);
    cx.include_ignored(false);
    cx.filtered_count(filtered);

    // Route console output through the context, which shows it only for failing tests.
    for (const method of ["debug", "log", "info", "warn", "error"]) {
      const capture = glue["__wbgtest_console_" + method];
      console[method] = (...args) => capture(args);
    }

    const ok = await cx.run(tests.map((name) => exports[name]));
    if (!ok) throw new Error("wasm-bindgen tests failed in workerd");
  },
};
`,
  );

  // Every generated file is embedded, including any JS snippets wasm-bindgen emitted.
  const files = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(dir, join(entry.parentPath, entry.name)).replaceAll("\\", "/"));
  const modules = files
    .filter((name) => name.endsWith(".js") || name.endsWith(".mjs") || name.endsWith(".wasm"))
    .map((name) => {
      const kind = name.endsWith(".wasm") ? "wasm" : "esModule";
      return `(name = ${JSON.stringify(name === "worker.mjs" ? "worker" : name)}, ${kind} = embed ${JSON.stringify(name)})`;
    })
    // The entry module must come first.
    .sort((a, b) => b.includes('"worker"') - a.includes('"worker"'));

  writeFileSync(
    join(dir, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (services = [(name = "tests", worker = .tests)]);
const tests :Workerd.Worker = (
  modules = [
    ${modules.join(",\n    ")}
  ],
  compatibilityDate = ${JSON.stringify(COMPATIBILITY_DATE)},
  compatibilityFlags = ${JSON.stringify(COMPATIBILITY_FLAGS)});
`,
  );

  const result = spawnSync("workerd", ["test", join(dir, "config.capnp")], { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}
