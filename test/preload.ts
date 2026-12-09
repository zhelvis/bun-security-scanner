/**
 * Keeps the record cache out of the developer's home directory.
 *
 * The cache is on by default in production and `bun test` runs the scanner against a mocked OSV API,
 * so without this every test run would write its fake records into `~/.cache/bun-security-scanner`.
 * One directory for the whole run, removed on exit. Tests that want to watch the cache make their own
 * and pass it to `createScanner` explicitly.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const dir = mkdtempSync(path.join(tmpdir(), "bss-cache-"));

process.env.BSS_CACHE_DIR = dir;

process.on("exit", () => {
  rmSync(dir, { recursive: true, force: true });
});
