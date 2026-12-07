import path from "node:path";
import * as v from "valibot";
import type { V1Query } from "./client/types.gen";
import { createOsvClient } from "./osv";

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

export interface ScannerOptions {
  /**
   * `fetch` implementation used for every OSV API request. Tests inject a mock
   * here instead of reaching for the network.
   */
  fetch?: typeof fetch;
}

/**
 * Builds a scanner instance. Bun itself loads the default {@link scanner}
 * export; this factory exists so tests can run the exact same code path with a
 * mocked OSV API.
 */
export function createScanner(options: ScannerOptions = {}): Bun.Security.Scanner {
  const osv = createOsvClient(options.fetch ?? globalThis.fetch);

  return {
    version: "1",
    async scan({ packages }) {
      const config = await getConfig(process.env.BSS_CONFIG_PATH);

      const scanned = packages
        .filter(
          (pkg) =>
            !config.excludes.some(
              (exclusion) => exclusion.name === pkg.name && exclusion.version === pkg.version,
            ),
        )
        .map((pkg) => ({ name: pkg.name, version: pkg.version }));

      const queries: V1Query[] = scanned.map((pkg) => ({
        version: pkg.version,
        package: {
          name: pkg.name,
          ecosystem: "npm",
        },
      }));

      const vulnsByPackage = await osv.queryBatch(queries);
      const idsByPackage = new Map<number, string[]>();
      const requested: string[] = [];

      for (const [index, vulns] of vulnsByPackage.entries()) {
        const ids = new Set<string>();

        for (const vuln of vulns) {
          if (vuln.id) {
            ids.add(vuln.id);
          }
        }

        if (ids.size > 0) {
          idsByPackage.set(index, [...ids]);
          requested.push(...ids);
        }
      }

      if (requested.length === 0) {
        return [];
      }

      const records = await osv.getVulnerabilities(requested);
      const advisories: Bun.Security.Advisory[] = [];
      const reported = new Set<string>();

      for (const [index, ids] of idsByPackage) {
        const pkg = scanned[index];

        if (!pkg) {
          continue;
        }

        for (const id of ids) {
          const key = `${pkg.name}@${pkg.version}:${id}`;

          if (reported.has(key)) {
            continue;
          }

          reported.add(key);

          const record = records.get(id);

          if (!record || record.withdrawn) {
            continue;
          }

          advisories.push({
            // Every OSV hit is fatal until severity assessment lands in #2.
            level: "fatal",
            // The vulnerability was reported for the package we asked about,
            // so attribute the advisory to it rather than to affected[0].
            package: pkg.name,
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
