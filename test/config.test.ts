import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { ConfigError, createScanner, getConfig } from "../src/index";
import type { OsvSeverity } from "../src/client/types.gen";
import { createOsvMock, packageFixture, severityEntry, vulnerabilityFixture } from "./helpers/osv";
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

  test("says what a scan that queried nothing did", async () => {
    await Bun.write(
      configPath,
      JSON.stringify({ excludes: [{ name: "safe-package", version: "2.0.0" }] }),
    );
    const mock = createOsvMock({ batch: [{ results: [{}] }] });
    const lines: string[] = [];
    const error = console.error;

    console.error = (line?: unknown) => {
      lines.push(String(line));
    };
    process.env.BSS_DEBUG = "1";

    try {
      const advisories = await createScanner({ fetch: mock.fetch }).scan({
        packages: [packageFixture("safe-package", "2.0.0")],
      });

      expect(advisories).toEqual([]);
      // The scan that looks suspiciously fast is the one a line about what it did is for; going
      // quiet when there was nothing to fetch leaves "did it run at all?" unanswered.
      expect(lines).toEqual(["[bun-security-scanner] 0 records, 0 served from the cache"]);
    } finally {
      console.error = error;
      delete process.env.BSS_DEBUG;
    }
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
    expect(failure).toBeInstanceOf(ConfigError);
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

    expect(failure).toBeInstanceOf(ConfigError);
    expect(mock.calls).toEqual([]);
  });

  /**
   * The policy is what decides whether an installation stops, so both directions are checked
   * through a scan rather than through `advisoryLevel` alone: the config has to reach it.
   */
  describe("blocking policy", () => {
    const CRITICAL = [severityEntry("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")];
    const HIGH = [severityEntry("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H")];
    const MEDIUM = [severityEntry("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L")];
    const LOW = [severityEntry("CVSS_V3", "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N")];
    const NONE: OsvSeverity[] = [];

    async function levels(config: unknown, severity: OsvSeverity[]): Promise<("fatal" | "warn")[]> {
      await Bun.write(configPath, JSON.stringify(config));

      const mock = createOsvMock({
        batch: [{ results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] }] }],
        vulnerabilities: {
          "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
            id: "GHSA-aaaa-aaaa-aaaa",
            package: "example-package",
            severity,
          }),
        },
      });

      const advisories = await createScanner({ fetch: mock.fetch }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      });

      return advisories.map((advisory) => advisory.level);
    }

    test("blocks from high when the file says nothing", async () => {
      expect(await levels({ excludes: [] }, CRITICAL)).toEqual(["fatal"]);
      expect(await levels({ excludes: [] }, HIGH)).toEqual(["fatal"]);
      expect(await levels({ excludes: [] }, MEDIUM)).toEqual(["warn"]);
      expect(await levels({ excludes: [] }, LOW)).toEqual(["warn"]);
      expect(await levels({ excludes: [] }, NONE)).toEqual(["warn"]);
    });

    test("block: low stops what the default would only report", async () => {
      expect(await levels({ block: "low" }, LOW)).toEqual(["fatal"]);
      expect(await levels({ block: "low" }, NONE)).toEqual(["warn"]);
    });

    test("block: critical lets a high severity through", async () => {
      expect(await levels({ block: "critical" }, HIGH)).toEqual(["warn"]);
      expect(await levels({ block: "critical" }, CRITICAL)).toEqual(["fatal"]);
    });

    test("onUnknown: fatal stops a record that published no severity", async () => {
      expect(await levels({ onUnknown: "fatal" }, NONE)).toEqual(["fatal"]);
      // and only those: a policy about unknown severities must not move a scored one.
      expect(await levels({ onUnknown: "fatal" }, MEDIUM)).toEqual(["warn"]);
    });

    test.each([
      ['{"block": "urgent"}', "block"],
      ['{"block": ""}', "block"],
      ['{"block": null}', "block"],
      ['{"onUnknown": "ignore"}', "onUnknown"],
      ['{"onUnknown": "unknown"}', "onUnknown"],
      ['{"block": "high", "onUnknown": "maybe"}', "onUnknown"],
      ['{"excludes": "safe-package"}', "excludes"],
      ['{"excludes": [{"name": "safe-package"}]}', "excludes[0].version"],
      ['{"excludes": [{"name": 1, "version": "1.0.0"}]}', "excludes[0].name"],
      ["[]", "must be an object"],
    ])("names the offending key of %s", async (contents, expected) => {
      await Bun.write(configPath, contents);
      const mock = createOsvMock();

      const failure = (await rejection(
        createScanner({ fetch: mock.fetch }).scan({
          packages: [packageFixture("example-package", "1.0.0")],
        }),
      )) as ConfigError;

      expect(failure).toBeInstanceOf(ConfigError);
      expect(failure.message).toContain(expected);
      // Fails closed: the request that would have installed the package is never made.
      expect(mock.calls).toEqual([]);
    });

    test("says what is missing instead of echoing the validator", async () => {
      await Bun.write(configPath, '{"excludes": [{"name": "safe-package"}]}');
      const mock = createOsvMock();

      const failure = (await rejection(
        createScanner({ fetch: mock.fetch }).scan({
          packages: [packageFixture("example-package", "1.0.0")],
        }),
      )) as ConfigError;

      expect(failure.message).toContain('"excludes[0].version" is required');
    });

    test("names the file the user has to fix", async () => {
      await Bun.write(configPath, '{"block": "urgent"}');
      const mock = createOsvMock();

      const failure = (await rejection(
        createScanner({ fetch: mock.fetch }).scan({
          packages: [packageFixture("example-package", "1.0.0")],
        }),
      )) as ConfigError;

      expect(failure.configPath).toBe(configPath);
      expect(failure.message).toContain(configPath);
    });

    test("says what is wrong with the JSON rather than throwing it raw", async () => {
      await Bun.write(configPath, "{ not json");
      const mock = createOsvMock();

      const failure = (await rejection(
        createScanner({ fetch: mock.fetch }).scan({
          packages: [packageFixture("example-package", "1.0.0")],
        }),
      )) as ConfigError;

      expect(failure.message).toContain("is not valid JSON");
      expect(failure.cause).toBeInstanceOf(Error);
    });

    test("getConfig reads the defaults of a file that only excludes", async () => {
      await Bun.write(configPath, JSON.stringify({ excludes: [] }));

      expect(await getConfig(configPath)).toEqual({
        excludes: [],
        block: "high",
        onUnknown: "warn",
      });
    });

    test("getConfig accepts a policy without exclusions", async () => {
      await Bun.write(configPath, JSON.stringify({ block: "critical", onUnknown: "fatal" }));

      expect(await getConfig(configPath)).toEqual({
        excludes: [],
        block: "critical",
        onUnknown: "fatal",
      });
    });

    test("getConfig of a missing file says the defaults rather than failing", async () => {
      rmSync(configPath, { force: true });

      expect(await getConfig(configPath)).toEqual({
        excludes: [],
        block: "high",
        onUnknown: "warn",
      });
    });
  });
});
