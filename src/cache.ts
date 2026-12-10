import { mkdir, rename, stat, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import type { OsvVulnerability } from "./client/types.gen";

/**
 * Cache for OSV vulnerability records.
 *
 * `POST /v1/querybatch` answers with an id and a `modified` stamp, and the scanner then pays a
 * `GET /v1/vulns/{id}` per advisory — around 200 ms each, which is most of a large scan and is paid
 * again on every install. OSV's own `modified` says whether a record can have changed, so a record
 * already stored under that stamp cannot return anything newer and the request is skipped. There is
 * no TTL and no guessing: the stamp is the freshness rule, and the absence of a stamp means fetch.
 *
 * A cache is an optimization, not a security control, so it is the one place where swallowing an
 * error is correct: an unwritable, unreadable or corrupt cache degrades to a miss and the scan
 * reaches the network instead. Nothing here may block an installation — that remains the job of the
 * OSV client, which still fails closed.
 */
export interface RecordCache {
  /**
   * The stored record for `id`, only when it was stored under exactly `modified`.
   *
   * `modified` undefined means the batch answer did not carry a stamp, so nothing can be trusted
   * and the answer is always a miss.
   */
  get(id: string, modified: string | undefined): Promise<OsvVulnerability | null>;
  /** Stores the record as OSV returned it. Nothing is derived from it, so any later reader is whole. */
  set(id: string, record: OsvVulnerability): Promise<void>;
  /** Drops a record. Called when the API says the id no longer exists, so a stale entry cannot survive. */
  delete(id: string): Promise<void>;
  /** Counters for `BSS_DEBUG` and for tests; never a decision. */
  stats(): CacheStats;
}

export interface CacheStats {
  /** Whether the cache is consulted at all. */
  enabled: boolean;
  /** Lookups that had a stamp to compare. */
  reads: number;
  /** Lookups answered from disk. */
  hits: number;
  /** Records written. */
  writes: number;
  /** Entries dropped to stay inside the size bound. */
  evictions: number;
  /** Filesystem or parse errors swallowed, which turned into misses. */
  failures: number;
}

export interface FileCacheOptions {
  /** Directory the records live in; defaults to {@link defaultCacheDir}. */
  dir?: string;
  /** Entries kept before the oldest are dropped. */
  maxEntries?: number;
}

/** Set to `off`, `0` or `false` to keep the scanner off the cache entirely. */
export const CACHE_ENV = "BSS_CACHE";
/** Overrides the directory; useful on a shared runner or to keep a cache per project. */
export const CACHE_DIR_ENV = "BSS_CACHE_DIR";

/**
 * Versioned segment in the path, so changing the on-disk shape invalidates every entry at once
 * rather than serving records the new code cannot read.
 */
const CACHE_VERSION = "records-v1";

/**
 * Ceiling on stored records. A tree with ~3 000 packages yields ~600 ids, so 10 000 is far above any
 * real scan; past it the least recently written entries go, because ids that stopped appearing in
 * batch answers would otherwise accumulate forever. Eviction is by write time — a hit does not
 * renew an entry — so the worst case is a re-fetch, never a stale record.
 */
const MAX_ENTRIES = 10_000;

/** Where a sweep evicts to, so it does not run on every write once the cache is at the ceiling. */
const EVICT_TO = 8_000;
const DISABLED = new Set(["off", "0", "false", "no"]);

/** `${XDG_CACHE_HOME:-~/.cache}/bun-security-scanner/records-v1`. */
export function defaultCacheDir(env: Record<string, string | undefined> = process.env): string {
  const override = env[CACHE_DIR_ENV]?.trim();

  if (override) {
    return path.resolve(override);
  }

  const xdg = env.XDG_CACHE_HOME?.trim();
  const base = xdg || path.join(env.HOME ?? ".", ".cache");

  return path.join(base, "bun-security-scanner", CACHE_VERSION);
}

/** Whether the environment asks for the cache at all. */
export function cacheEnabled(env: Record<string, string | undefined> = process.env): boolean {
  const value = env[CACHE_ENV]?.trim().toLowerCase();

  return value === undefined || !DISABLED.has(value);
}

/**
 * Whether two `modified` stamps state the same instant.
 *
 * They usually arrive as the same string, but not always: OSV's batch answer rounds to microseconds
 * (`2026-11-04T03:15:10.832238Z`) while the record for that same publish carries nanoseconds
 * (`2026-11-04T03:15:10.832238351Z`). Compared as text those are two different stamps, and a cache
 * that cannot match its own entries is a cache that silently does nothing while looking healthy. So
 * the comparison is by instant. A stamp that does not parse as a date is equal to nothing, including
 * another unparseable stamp: where freshness cannot be compared, the network decides.
 */
function sameStamp(a: string, b: string): boolean {
  if (a === b) {
    return true;
  }

  const first = Date.parse(a);
  const second = Date.parse(b);

  return !Number.isNaN(first) && first === second;
}

/**
 * The directory for records fetched from `origin`.
 *
 * The canonical API gets the plain path. Anything else — a mirror, a proxy, a private deployment —
 * gets a subdirectory named after itself, because a record from a mirror answering for the same
 * `id` + `modified` as one from `api.osv.dev` would be a different answer served as the same one.
 *
 * @param origin the base URL the client is configured with
 * @param canonical the base URL that owns the plain path, so the caller decides rather than the cache
 */
export function cacheDirFor(
  origin: string,
  canonical: string,
  env: Record<string, string | undefined> = process.env,
): string {
  const base = defaultCacheDir(env);

  if (origin === canonical) {
    return base;
  }

  try {
    const url = new URL(origin);

    return path.join(base, `origin-${fingerprint(`${url.origin}${url.pathname}`)}`);
  } catch {
    return path.join(base, `origin-${fingerprint(origin)}`);
  }
}

/** A cache that does nothing, for `BSS_CACHE=off` and for tests that assert nothing is touched. */
export function createNullCache(): RecordCache {
  const stats: CacheStats = {
    enabled: false,
    reads: 0,
    hits: 0,
    writes: 0,
    evictions: 0,
    failures: 0,
  };

  return {
    async get() {
      return null;
    },
    async set() {},
    async delete() {},
    stats: () => ({ ...stats }),
  };
}

/** What one entry looks like on disk: the record, plus the stamp it was fetched under. */
interface CachedRecord {
  readonly modified: string;
  readonly record: OsvVulnerability;
}

/**
 * Filesystem-backed cache: one JSON file per record, written to a temporary name and renamed, so two
 * installs racing on the same directory cannot read a half-written record or interleave into one file.
 */
export function createFileCache(options: FileCacheOptions = {}): RecordCache {
  const dir = options.dir ?? defaultCacheDir();
  const maxEntries = options.maxEntries ?? MAX_ENTRIES;
  const stats: CacheStats = {
    enabled: true,
    reads: 0,
    hits: 0,
    writes: 0,
    evictions: 0,
    failures: 0,
  };

  // A directory that cannot be created is settled once: the cache goes silent for the rest of the
  // scan rather than failing on every record.
  let directory: Promise<boolean> | null = null;
  let sweep: Promise<void> | null = null;

  async function ensureDir(): Promise<boolean> {
    directory ??= mkdir(dir, { recursive: true })
      .then(() => true)
      .catch(() => {
        stats.enabled = false;
        stats.failures += 1;

        return false;
      });

    return directory;
  }

  async function evictOldest(): Promise<void> {
    const entries = await readdirNames();

    if (entries.length <= maxEntries) {
      return;
    }

    const stamps = await Promise.all(
      entries.map(async (name) => ({
        name,
        modified: await mtime(path.join(dir, name)),
      })),
    );

    stamps.sort((a, b) => a.modified - b.modified);

    // Evict to below the ceiling rather than to the ceiling, so a cache at its limit does not sweep
    // on every write. `EVICT_TO` cannot exceed the ceiling the caller asked for.
    const keep = Math.min(EVICT_TO, maxEntries);

    for (const { name } of stamps.slice(0, Math.max(stamps.length - keep, 0))) {
      await remove(path.join(dir, name));
      stats.evictions += 1;
    }
  }

  return {
    async get(id, modified) {
      if (modified === undefined) {
        // No stamp from the batch: the record may have changed and there is no way to tell, so the
        // network is asked. Serving a stale record would be the one way this cache could lie.
        return null;
      }

      if (!(await ensureDir())) {
        return null;
      }

      stats.reads += 1;

      try {
        const file = Bun.file(path.join(dir, fileOf(id)));

        // Absent is the ordinary case, not a failure: counting it as one would make the counter
        // meaningless for the thing it exists to report, an entry that is there and cannot be read.
        if (!(await file.exists())) {
          return null;
        }

        const stored = await readJson(file);

        if (!stored || !sameStamp(stored.modified, modified) || stored.record.id !== id) {
          return null;
        }

        stats.hits += 1;

        return stored.record;
      } catch {
        // The contract of the cache: it may be useless, it may be slow, it does not get to fail an
        // installation. Whatever went wrong here, the answer is the same as an empty cache.
        stats.failures += 1;

        return null;
      }
    },

    async set(id, record) {
      const modified = typeof record.modified === "string" ? record.modified : undefined;

      if (modified === undefined || !(await ensureDir())) {
        // A record with no stamp cannot be validated on a later read, so storing it would only grow
        // a pile of entries that are always misses.
        return;
      }

      // Once per process, and only after the first write: a scan that hits every record should not
      // pay for a directory walk it does not need.
      sweep ??= evictOldest().catch(() => {
        stats.failures += 1;
      });
      await sweep;

      const target = path.join(dir, fileOf(id));
      const temporary = `${target}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`;

      try {
        const body: CachedRecord = { modified, record };

        await writeFile(temporary, JSON.stringify(body));
        await rename(temporary, target);
        stats.writes += 1;
      } catch {
        // Disk full, read-only mount, deleted under us: the record was fetched anyway, so the scan
        // loses nothing but the next install's shortcut.
        stats.failures += 1;
        await remove(temporary);
      }
    },

    async delete(id) {
      if (!(await ensureDir())) {
        return;
      }

      await remove(path.join(dir, fileOf(id)));
    },

    stats: () => ({ ...stats }),
  };

  async function readdirNames(): Promise<string[]> {
    try {
      return Array.from(new Bun.Glob("*.json").scanSync({ cwd: dir, onlyFiles: true }));
    } catch {
      stats.failures += 1;

      return [];
    }
  }

  async function mtime(file: string): Promise<number> {
    try {
      return (await stat(file)).mtimeMs;
    } catch {
      return 0;
    }
  }

  async function readJson(file: ReturnType<typeof Bun.file>): Promise<CachedRecord | null> {
    let contents: unknown;

    try {
      contents = await file.json();
    } catch {
      stats.failures += 1;

      return null;
    }

    // A record needs the stamp it was fetched under, to be compared by, and its own id, to be matched
    // against. Anything else is an entry that is there and cannot be used — a truncated write, a
    // hand-edited file, or a cache left by a version that stored something else — and `failures`
    // counts exactly that.
    const entry = contents as { modified?: unknown; record?: { id?: unknown } } | null;

    if (typeof entry?.modified !== "string" || typeof entry.record?.id !== "string") {
      stats.failures += 1;

      return null;
    }

    return contents as CachedRecord;
  }

  async function remove(file: string): Promise<void> {
    try {
      await unlink(file);
    } catch {
      // Missing or unremovable: an entry that cannot be read is already a miss.
    }
  }
}

/**
 * A name that cannot escape the cache directory.
 *
 * Ids come from the network, so `../../.ssh/authorized_keys` is an id someone could publish. Every
 * character outside a safe set becomes `_`, and the fingerprint of the untouched id keeps the name
 * unique — sanitising alone would fold two different ids onto one file, which would then serve one
 * package's record for another.
 */
function fileOf(id: string): string {
  return `${id.replace(/[^A-Za-z0-9._+-]/g, "_").slice(0, 80)}-${fingerprint(id)}.json`;
}

/** FNV-1a over the id; enough to separate ids that sanitise to the same name. */
function fingerprint(value: string): string {
  let hash = 0x811c_9dc5;

  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x0100_0193) >>> 0;
  }

  return hash.toString(16).padStart(8, "0");
}
