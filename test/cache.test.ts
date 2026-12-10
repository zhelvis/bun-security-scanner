import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { OsvVulnerability } from "../src/client/types.gen";
import {
  cacheDirFor,
  cacheEnabled,
  createFileCache,
  createNullCache,
  createScanner,
  defaultCacheDir,
  type RecordCache,
} from "../src/index";
import { createOsvMock, packageFixture, vulnerabilityFixture, type OsvMock } from "./helpers/osv";
import { rejection } from "./helpers/rejection";

const ID = "GHSA-aaaa-aaaa-aaaa";
const STAMP = "2024-11-15T22:25:53Z";

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "bss-cache-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** The record files the cache has written, ignoring the temporary ones. */
function stored(): string[] {
  try {
    return readdirSync(dir).filter((name) => name.endsWith(".json"));
  } catch {
    return [];
  }
}

function record(modified: string | undefined = STAMP): OsvVulnerability {
  return vulnerabilityFixture({ id: ID, package: "example-package", modified });
}

/**
 * One package, one vulnerability. The record carries exactly the stamp the batch answer carries, since
 * that is what the two are compared by; `modified: null` is OSV saying nothing about freshness, and
 * `served: false` is the record having gone away.
 */
function osv(options: { modified?: string | null; served?: boolean } = {}): OsvMock {
  const modified = options.modified === null ? undefined : (options.modified ?? STAMP);

  return createOsvMock({
    batch: [{ results: [{ vulns: [modified === undefined ? { id: ID } : { id: ID, modified }] }] }],
    vulnerabilities: options.served === false ? {} : { [ID]: { ...record(), modified } },
  });
}

/** Batch answers naming `ID` under the given stamps; each scan consumes one entry, in order. */
function batchWith(...stamps: string[]): Record<string, unknown>[] {
  return stamps.map((modified) => ({ results: [{ vulns: [{ id: ID, modified }] }] }));
}

/**
 * A mock whose batch answer and record carry the given stamps. They are separate arguments because
 * the two are not always the same text — real OSV rounds one of them — and that difference is what
 * some of these tests are about.
 */
function stamped(batchStamp: string, recordStamp: string): OsvMock {
  return createOsvMock({
    batch: batchWith(batchStamp),
    vulnerabilities: { [ID]: record(recordStamp) },
  });
}

function scan(cache: RecordCache | false, mock: OsvMock) {
  return createScanner({
    fetch: mock.fetch,
    osv: { cache, maxRetries: 0, requestTimeoutMs: 0 },
  }).scan({ packages: [packageFixture("example-package", "1.0.0")] });
}

describe("record cache during a scan", () => {
  test("fetches every record once and none of them the second time", async () => {
    const cache = createFileCache({ dir });
    const cold = osv();
    const warm = osv();

    const first = await scan(cache, cold);
    const second = await scan(cache, warm);

    expect(first).toHaveLength(1);
    expect(second).toEqual(first);
    expect(cold.vulnCalls()).toHaveLength(1);
    expect(warm.vulnCalls()).toEqual([]);
  });

  test("counts what it served", async () => {
    const cache = createFileCache({ dir });

    await scan(cache, osv());
    await scan(cache, osv());

    expect(cache.stats()).toMatchObject({
      // Two lookups, one of them cold: the entry did not exist yet on the first scan.
      enabled: true,
      reads: 2,
      hits: 1,
      writes: 1,
      failures: 0,
    });
  });

  test("asks again when the batch reports a newer record", async () => {
    const cache = createFileCache({ dir });
    await scan(cache, osv({ modified: STAMP }));

    const changed = osv({ modified: "2025-06-01T00:00:00Z" });
    await scan(cache, changed);

    expect(changed.vulnCalls()).toHaveLength(1);
    expect(cache.stats()).toMatchObject({ hits: 0, reads: 2, writes: 2 });
  });

  test("asks again when the batch carries no stamp, and stores nothing", async () => {
    const cache = createFileCache({ dir });

    await scan(cache, osv({ modified: null }));
    await scan(cache, osv({ modified: null }));

    // No `modified` in the batch answer means freshness is unknown, and an unknown cannot be
    // compared: every scan pays for the record, and the entry that could not be validated is not kept.
    expect(stored()).toEqual([]);
    expect(cache.stats()).toMatchObject({ reads: 0, hits: 0, writes: 0 });
  });

  test("treats a corrupted entry as a miss and still reports the vulnerability", async () => {
    const cache = createFileCache({ dir });
    await scan(cache, osv());

    expect(stored()).toHaveLength(1);
    writeFileSync(path.join(dir, stored()[0]!), "{ truncated");

    const again = osv();
    const advisories = await scan(cache, again);

    expect(advisories).toHaveLength(1);
    expect(again.vulnCalls()).toHaveLength(1);
    expect(cache.stats().failures).toBeGreaterThan(0);
  });

  test("does not serve a record that does not name itself", async () => {
    const cache = createFileCache({ dir });
    await scan(cache, osv());
    writeFileSync(
      path.join(dir, stored()[0]!),
      JSON.stringify({ modified: STAMP, record: { id: "GHSA-someone-else", modified: STAMP } }),
    );

    const again = osv();

    expect(await scan(cache, again)).toHaveLength(1);
    expect(again.vulnCalls()).toHaveLength(1);
  });

  test("completes when the cache cannot be created or written", async () => {
    const blocker = path.join(dir, "blocker");
    writeFileSync(blocker, "a file where a directory should be");
    const cache = createFileCache({ dir: path.join(blocker, "records-v1") });

    const advisories = await scan(cache, osv());

    // A cache is an optimization, not a control: it may be slow or useless, never in the way.
    expect(advisories).toHaveLength(1);
    expect(advisories[0]?.description).toStartWith("Security issue in example-package [");
    expect(cache.stats().enabled).toBe(false);
  });

  test("still blocks when the scan itself fails, cache or no cache", async () => {
    const blocker = path.join(dir, "blocker");
    writeFileSync(blocker, "a file where a directory should be");
    const cache = createFileCache({ dir: path.join(blocker, "records-v1") });
    const broken = createOsvMock({ batch: [], status: 500 });

    const failure = await rejection(scan(cache, broken));

    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).name).toBe("OsvError");
  });

  test("evicts a record the API no longer serves", async () => {
    const cache = createFileCache({ dir });
    await scan(cache, osv({ modified: STAMP }));

    expect(stored()).toHaveLength(1);

    // The batch now reports a newer stamp, so the entry is not usable and the record is fetched —
    // and the API says it is gone. Whatever is on disk describes a vulnerability that no longer exists.
    const withdrawn = osv({ modified: "2025-06-01T00:00:00Z", served: false });

    expect(await scan(cache, withdrawn)).toEqual([]);
    expect(stored()).toEqual([]);
  });

  test("serves an entry whose stamp differs only in precision, which is how OSV reports it", async () => {
    const cache = createFileCache({ dir });
    // Not invented: for one and the same publish, OSV's batch answer rounds `modified` to
    // microseconds while the record itself carries nanoseconds. Compared as text those are two
    // different stamps, and a cache that cannot match its own entries is a cache that does nothing
    // while reporting that it tried.
    const microseconds = "2026-11-04T03:15:10.832238Z";
    const nanoseconds = "2026-11-04T03:15:10.832238351Z";
    const mock = createOsvMock({
      batch: batchWith(microseconds, microseconds),
      vulnerabilities: { [ID]: record(nanoseconds) },
    });

    await scan(cache, mock);
    await scan(cache, mock);

    expect(mock.vulnCalls()).toHaveLength(1);
    expect(cache.stats()).toMatchObject({ hits: 1, failures: 0 });
  });

  test("does not serve an entry for a stamp that is merely close", async () => {
    const cache = createFileCache({ dir });

    await scan(cache, stamped("2026-11-04T03:15:10.832238Z", "2026-11-04T03:15:10.832238351Z"));

    // One millisecond later is a different statement about the record, and the network answers for it.
    const moved = stamped("2026-11-04T03:15:10.833238Z", "2026-11-04T03:15:10.833238Z");
    await scan(cache, moved);

    expect(moved.vulnCalls()).toHaveLength(1);
  });

  test("neither reads nor writes when it is switched off", async () => {
    await scan(createNullCache(), osv());
    await scan(false, osv());

    expect(stored()).toEqual([]);
    expect(createNullCache().stats()).toEqual({
      enabled: false,
      reads: 0,
      hits: 0,
      writes: 0,
      evictions: 0,
      failures: 0,
    });
  });

  test("does not answer a mirror from the API's cache", async () => {
    const scanOfficial = () =>
      createScanner({ fetch: osv().fetch, osv: { maxRetries: 0, requestTimeoutMs: 0 } }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      });

    await scanOfficial();

    // Same package, same record, different origin: what is on disk was fetched from somewhere else,
    // and OSV data from a mirror is not a promise about api.osv.dev.
    const mirror = osv();
    await createScanner({
      fetch: mirror.fetch,
      osv: { baseUrl: "https://mirror.example", maxRetries: 0, requestTimeoutMs: 0 },
    }).scan({ packages: [packageFixture("example-package", "1.0.0")] });

    expect(mirror.vulnCalls()).toHaveLength(1);
  });
});

describe("createFileCache", () => {
  test("keeps an id inside the cache directory", async () => {
    const cache = createFileCache({ dir });
    const hostile = "../../../../../../etc/passwd";

    await cache.set(hostile, { id: hostile, modified: STAMP });

    // Ids come from the network, so this is a request someone could serve, not a hypothetical.
    const names = stored();

    expect(names).toHaveLength(1);
    expect(names[0]).not.toContain("/");
    expect(path.resolve(dir, names[0]!)).toStartWith(path.resolve(dir));
    expect(await cache.get(hostile, STAMP)).toMatchObject({ id: hostile });
  });

  test("separates ids that share a sanitised name", async () => {
    const cache = createFileCache({ dir });

    await cache.set("GHSA-a:b", { id: "GHSA-a:b", modified: STAMP });
    await cache.set("GHSA-a/b", { id: "GHSA-a/b", modified: STAMP });

    // Both sanitise to `GHSA-a_b`, so without the fingerprint one record would answer for the other.
    expect(stored()).toHaveLength(2);
    expect(await cache.get("GHSA-a:b", STAMP)).toMatchObject({ id: "GHSA-a:b" });
    expect(await cache.get("GHSA-a/b", STAMP)).toMatchObject({ id: "GHSA-a/b" });
  });

  test("stores nothing for a record with no stamp to validate it by", async () => {
    const cache = createFileCache({ dir });

    await cache.set(ID, { ...record(), modified: undefined });

    expect(stored()).toEqual([]);
    expect(await cache.get(ID, STAMP)).toBeNull();
  });

  test("leaves one whole record when writers race on the same id", async () => {
    const cache = createFileCache({ dir });
    const summaries = Array.from({ length: 24 }, (_, index) => `Summary ${index}`);

    await Promise.all(summaries.map((summary) => cache.set(ID, { ...record(), summary })));

    // Every writer renames its own temporary file, so the directory holds one entry and it parses.
    expect(stored()).toHaveLength(1);
    expect(readdirSync(dir).filter((name) => name.endsWith(".tmp"))).toEqual([]);

    // Whichever writer won, the entry on disk is one whole record that parses.
    expect(summaries).toContain((await cache.get(ID, STAMP))?.summary ?? "");
  });

  test("drops the oldest entries past the ceiling", async () => {
    const warm = createFileCache({ dir, maxEntries: 100 });

    for (let index = 0; index < 10; index += 1) {
      await warm.set(`GHSA-${index}`, { id: `GHSA-${index}`, modified: STAMP });
    }

    expect(stored()).toHaveLength(10);

    // The sweep runs once, before the first write of a process, so a fresh instance over the same
    // directory is what finds it over the ceiling.
    const crowded = createFileCache({ dir, maxEntries: 3 });
    await crowded.set("GHSA-new", { id: "GHSA-new", modified: STAMP });

    expect(crowded.stats().evictions).toBe(7);
    expect(stored()).toHaveLength(4);
  });

  test("misses rather than throwing on an entry it cannot read", async () => {
    const cache = createFileCache({ dir });
    await cache.set(ID, record());

    expect(stored()).toHaveLength(1);

    // Valid JSON with the wrong shape: an entry written by a version that stored something else, or
    // edited by hand. The answer is a miss, and a failure the debug line can show.
    writeFileSync(path.join(dir, stored()[0]!), JSON.stringify({ modified: 7 }));

    expect(await cache.get(ID, STAMP)).toBeNull();
    expect(cache.stats().failures).toBeGreaterThan(0);

    // A file the cache did not write is nobody's business, and does not become a hit for anyone.
    writeFileSync(path.join(dir, "stray.json"), "nope");

    expect(await cache.get("GHSA-unrelated-1111-1111", STAMP)).toBeNull();
  });
});

describe("cache environment", () => {
  test.each(["off", "0", "false", "no", "OFF"])("treats %s as switched off", (value) => {
    expect(cacheEnabled({ BSS_CACHE: value })).toBeFalse();
  });

  test.each(["on", "1", "", undefined])("treats %s as on", (value) => {
    expect(cacheEnabled({ BSS_CACHE: value })).toBeTrue();
  });

  test("prefers BSS_CACHE_DIR over the XDG default", () => {
    expect(defaultCacheDir({ BSS_CACHE_DIR: "/tmp/elsewhere" })).toBe("/tmp/elsewhere");
  });

  test("puts the cache under XDG_CACHE_HOME when it is set", () => {
    expect(defaultCacheDir({ XDG_CACHE_HOME: "/xdg" })).toBe(
      path.join("/xdg", "bun-security-scanner", "records-v1"),
    );
  });

  test("falls back to the home cache directory", () => {
    expect(defaultCacheDir({ HOME: "/home/user" })).toBe(
      path.join("/home/user", ".cache", "bun-security-scanner", "records-v1"),
    );
  });

  test("names a versioned directory, so an old format cannot be read as a new one", () => {
    expect(defaultCacheDir({ BSS_CACHE_DIR: "/c" })).not.toContain("records-v2");
    expect(defaultCacheDir({ XDG_CACHE_HOME: "/c" })).toContain("records-v1");
  });

  test("gives the canonical API the plain directory and every other origin its own", () => {
    const canonical = "https://api.osv.dev";

    expect(cacheDirFor(canonical, canonical, { BSS_CACHE_DIR: "/c" })).toBe("/c");

    const mirror = cacheDirFor("https://mirror.example/osv", canonical, { BSS_CACHE_DIR: "/c" });

    expect(mirror).toStartWith(path.join("/c", "origin-"));
    expect(mirror).not.toBe(
      cacheDirFor("https://other.example/osv", canonical, { BSS_CACHE_DIR: "/c" }),
    );
  });
});
