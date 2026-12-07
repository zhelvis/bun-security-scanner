import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createScanner } from "../src/index";
import { createOsvMock, packageFixture } from "./helpers/osv";
import { rejection } from "./helpers/rejection";

let dir: string;
let configPath: string;
let cwdBefore: string;

function queriedNames(mock: ReturnType<typeof createOsvMock>): string[] {
  const queries = (
    mock.batchCalls()[0]?.body as { queries?: Array<{ package?: { name?: string } }> } | undefined
  )?.queries;

  return (queries ?? []).map((query) => query.package?.name ?? "");
}

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "bss-config-"));
  configPath = path.join(dir, "bun-security-scanner.json");
  cwdBefore = process.cwd();
  // Point at a file that does not exist unless a test creates it, so the scan
  // never picks up a config left in the repository root.
  process.env.BSS_CONFIG_PATH = configPath;
});

afterEach(() => {
  process.chdir(cwdBefore);
  rmSync(dir, { recursive: true, force: true });
  delete process.env.BSS_CONFIG_PATH;
});

describe("configuration", () => {
  test("runs without exclusions when no config file exists", async () => {
    const mock = createOsvMock({ batch: [{ results: [{}] }] });

    await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(queriedNames(mock)).toEqual(["example-package"]);
  });

  test("loads the config from BSS_CONFIG_PATH", async () => {
    await Bun.write(
      configPath,
      JSON.stringify({ excludes: [{ name: "safe-package", version: "2.0.0" }] }),
    );
    const mock = createOsvMock({ batch: [{ results: [{}] }] });

    await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("safe-package", "2.0.0"),
      ],
    });

    expect(queriedNames(mock)).toEqual(["example-package"]);
  });

  test("excludes only when both name and version match", async () => {
    await Bun.write(
      configPath,
      JSON.stringify({ excludes: [{ name: "safe-package", version: "2.0.0" }] }),
    );
    const mock = createOsvMock({ batch: [{ results: [{}] }] });

    await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("safe-package", "1.9.0"), packageFixture("safe-package", "2.0.0")],
    });

    expect(mock.batchCalls()[0]?.body).toEqual({
      queries: [{ version: "1.9.0", package: { name: "safe-package", ecosystem: "npm" } }],
    });
  });

  test("falls back to ./bun-security-scanner.json in the working directory", async () => {
    await Bun.write(path.join(dir, "bun-security-scanner.json"), JSON.stringify({ excludes: [] }));
    delete process.env.BSS_CONFIG_PATH;
    const mock = createOsvMock({ batch: [{ results: [{}] }] });

    process.chdir(dir);
    await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(queriedNames(mock)).toEqual(["example-package"]);
  });

  test("rejects the scan when the config has an unexpected shape", async () => {
    await Bun.write(configPath, JSON.stringify({ excludes: "safe-package" }));
    const mock = createOsvMock();

    const failure = await rejection(
      createScanner({ fetch: mock.fetch }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    );

    // An unusable config must block the install, not fall back to the defaults.
    expect(failure).toBeInstanceOf(Error);
    expect(mock.calls).toEqual([]);
  });

  test("rejects the scan when the config is not valid JSON", async () => {
    await Bun.write(configPath, "{ not json");
    const mock = createOsvMock();

    const failure = await rejection(
      createScanner({ fetch: mock.fetch }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    );

    expect(failure).toBeInstanceOf(Error);
    expect(mock.calls).toEqual([]);
  });
});
