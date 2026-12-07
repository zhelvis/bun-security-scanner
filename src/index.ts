import path from "node:path";
import * as v from "valibot";
import type { V1Query } from "./client/types.gen";
import { createOsvClient, OsvError, type OsvClientOptions } from "./osv";

const packageSchema = v.object({
  name: v.string(),
  version: v.string(),
});

const configSchema = v.object({
  excludes: v.optional(v.array(packageSchema), new Array<v.InferOutput<typeof packageSchema>>()),
});

async function getConfig(
  source = "./bun-security-scanner.json",
): Promise<v.InferOutput<typeof configSchema>> {
  const config = Bun.file(path.resolve(process.cwd(), source));

  if (!(await config.exists())) {
    return v.getDefaults(configSchema);
  }

  const json = await config.json();

  return v.parse(configSchema, json);
}

interface Target {
  name: string;
  version: string;
}

/**
 * Packages to ask OSV about: excluded ones are dropped and identical `name@version` entries are
 * collapsed, so a dependency shared by the whole tree is queried and reported once.
 */
function collectTargets(packages: Bun.Security.Package[], excludes: Target[]): Target[] {
  const targets: Target[] = [];
  const seen = new Set<string>();

  for (const pkg of packages) {
    if (
      excludes.some((exclusion) => exclusion.name === pkg.name && exclusion.version === pkg.version)
    ) {
      continue;
    }

    const key = `${pkg.name}\u0000${pkg.version}`;

    if (seen.has(key)) {
      continue;
    }

    seen.add(key);
    targets.push({ name: pkg.name, version: pkg.version });
  }

  return targets;
}

interface Hit {
  name: string;
  version: string;
  ids: string[];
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
      const config = await getConfig(process.env.BSS_CONFIG_PATH);
      const targets = collectTargets(packages, config.excludes);

      const queries: V1Query[] = targets.map((target) => ({
        version: target.version,
        package: {
          name: target.name,
          ecosystem: "npm",
        },
      }));

      const vulnsByTarget = await osv.queryBatch(queries);
      const hits: Hit[] = [];
      const requested: string[] = [];

      for (const [index, target] of targets.entries()) {
        const vulns = vulnsByTarget[index];

        if (!vulns) {
          // `queryBatch` promises one result set per query, in query order.
          throw new OsvError("queryBatch", `no result set for ${target.name}@${target.version}`);
        }

        const ids = new Set<string>();

        for (const vuln of vulns) {
          if (vuln.id) {
            ids.add(vuln.id);
          }
        }

        if (ids.size === 0) {
          continue;
        }

        hits.push({ ...target, ids: [...ids] });
        requested.push(...ids);
      }

      if (requested.length === 0) {
        return [];
      }

      const records = await osv.getVulnerabilities(requested);
      const advisories: Bun.Security.Advisory[] = [];

      for (const hit of hits) {
        for (const id of hit.ids) {
          const record = records.get(id);

          // A missing record is an id that went stale between the two calls, and a withdrawn one
          // was retracted by its source; neither should block the installation.
          if (!record || record.withdrawn) {
            continue;
          }

          advisories.push({
            // Every OSV hit is fatal until severity assessment lands in #2.
            level: "fatal",
            // The vulnerability was reported for the package we asked about, so attribute the
            // advisory to it rather than to affected[0], which may blame a different package.
            package: hit.name,
            url: `https://osv.dev/vulnerability/${id}`,
            description: record.summary ?? null,
          });
        }
      }

      return advisories;
    },
  };
}

export const scanner: Bun.Security.Scanner = createScanner();
