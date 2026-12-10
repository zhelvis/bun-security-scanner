import type { V1Query } from "./client/types.gen";
import { getConfig, type Exclusion } from "./config";
import { createOsvClient, OsvError, type OsvClientOptions, type OsvHit } from "./osv";
import { advisoryDescription, assessSeverity } from "./severity";

/**
 * The CVSS and severity helpers are part of the public surface: the policy that turns an advisory
 * into a blocking level scores the same vectors a consumer would, and both should agree.
 */
export {
  cvssRatingFor,
  parseCvss,
  type CvssRating,
  type CvssScore,
  type CvssVersion,
} from "./cvss";
export { type Config, ConfigError, DEFAULT_CONFIG_PATH, type Exclusion, getConfig } from "./config";
export {
  type CacheStats,
  CACHE_DIR_ENV,
  cacheDirFor,
  cacheEnabled,
  CACHE_ENV,
  createFileCache,
  createNullCache,
  defaultCacheDir,
  type FileCacheOptions,
  type RecordCache,
} from "./cache";
export {
  advisoryDescription,
  advisoryLevel,
  assessSeverity,
  type BlockLevel,
  DEFAULT_POLICY,
  type Severity,
  type SeverityAssessment,
  type SeverityPolicy,
  type SeveritySource,
  type SeverityTarget,
  type UnknownAction,
} from "./severity";

interface Target {
  name: string;
  version: string;
}

/**
 * Packages to ask OSV about: excluded ones are dropped and identical `name@version` entries are
 * collapsed, so a dependency shared by the whole tree is queried and reported once.
 */
function collectTargets(
  packages: Bun.Security.Package[],
  excludes: readonly Exclusion[],
): Target[] {
  const targets: Target[] = [];
  const seen = new Set<string>();
  const excluded = new Set(excludes.map((exclusion) => key(exclusion.name, exclusion.version)));

  for (const pkg of packages) {
    const target = key(pkg.name, pkg.version);

    if (excluded.has(target) || seen.has(target)) {
      continue;
    }

    seen.add(target);
    targets.push({ name: pkg.name, version: pkg.version });
  }

  return targets;
}

function key(name: string, version: string): string {
  return `${name}\u0000${version}`;
}

/**
 * Prints one line about what the scan did when `BSS_DEBUG` is set, which is how a slow or suspiciously
 * fast scan gets explained without a profiler. Off by default: `bun install` output is the user's.
 */
function debug(line: string): void {
  if (process.env.BSS_DEBUG) {
    console.error(`[bun-security-scanner] ${line}`);
  }
}

interface Hit {
  name: string;
  version: string;
  vulns: OsvHit[];
}

/** Chains the vulnerabilities of every hit without copying them into an array of their own. */
function* everyVuln(hits: Hit[]): Generator<OsvHit> {
  for (const hit of hits) {
    yield* hit.vulns;
  }
}

export interface ScannerOptions {
  /**
   * `fetch` implementation used for every OSV API request. Tests inject a mock here instead of
   * reaching for the network.
   */
  fetch?: typeof fetch;
  /** OSV client settings; mainly used by tests to turn off retries and timeouts. */
  osv?: OsvClientOptions;
}

/**
 * Builds a scanner instance. Bun itself loads the default {@link scanner}
 * export; this factory exists so tests can run the exact same code path with a
 * mocked OSV API.
 */
export function createScanner(options: ScannerOptions = {}): Bun.Security.Scanner {
  const osv = createOsvClient({ ...options.osv, fetch: options.fetch ?? options.osv?.fetch });

  return {
    version: "1",
    async scan({ packages }) {
      const config = await getConfig();
      const targets = collectTargets(packages, config.excludes);

      const queries: V1Query[] = targets.map((target) => ({
        version: target.version,
        package: {
          name: target.name,
          ecosystem: "npm",
        },
      }));

      const foundByTarget = await osv.queryBatch(queries);
      const hits: Hit[] = [];

      for (const [index, target] of targets.entries()) {
        const vulns = foundByTarget[index];

        if (!vulns) {
          // `queryBatch` promises one result per query, in query order.
          throw new OsvError("queryBatch", `no result for ${target.name}@${target.version}`);
        }

        if (vulns.length > 0) {
          hits.push({ ...target, vulns });
        }
      }

      const records = await osv.getVulnerabilities(everyVuln(hits));
      const stats = osv.cacheStats();

      // One path, and one line, for a scan that found nothing too. A tree whose only package is
      // excluded is exactly the scan that looks suspiciously fast and is silently doing nothing, and
      // a debug line that goes quiet precisely then answers nothing.
      debug(`${records.size} records, ${stats.hits} served from the cache`);

      const advisories: Bun.Security.Advisory[] = [];
      const reported = new Set<string>();

      for (const hit of hits) {
        for (const { id } of hit.vulns) {
          // OSV may answer the same query with an id twice, and the same package can be reached
          // through two targets whose versions differ only in spelling. One line per finding.
          if (!reported.add(`${key(hit.name, hit.version)}\u0000${id}`)) {
            continue;
          }

          const record = records.get(id);

          // A missing record is an id that went stale between the two calls, and a withdrawn one
          // was retracted by its source; neither should block the installation.
          if (!record || record.withdrawn) {
            continue;
          }

          // Severity is resolved for the package we asked about, and the advisory is attributed to
          // it, rather than to affected[0], which may blame a different package entirely. The config
          // is the policy: `block` and `onUnknown` are exactly what `advisoryLevel` asks for.
          const assessment = assessSeverity(record, hit, config);

          advisories.push({
            level: assessment.level,
            package: hit.name,
            url: `https://osv.dev/vulnerability/${id}`,
            description: advisoryDescription(record.summary, assessment),
          });
        }
      }

      return advisories;
    },
  };
}

export const scanner: Bun.Security.Scanner = createScanner();
