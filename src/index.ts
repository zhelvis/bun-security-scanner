import path from "node:path";
import * as v from "valibot";
import { createClient } from "./client/client";
import { osvGetVulnById, osvQueryAffectedBatch } from "./client/sdk.gen";

const OSV_BASE_URL = "https://api.osv.dev";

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
  const client = createClient({ baseUrl: OSV_BASE_URL, fetch: options.fetch ?? globalThis.fetch });

  return {
    version: "1",
    async scan({ packages }) {
      const config = await getConfig(process.env.BSS_CONFIG_PATH);

      const feed = await osvQueryAffectedBatch({
        client,
        body: {
          queries: packages
            .filter(
              (pkg) =>
                !config.excludes.some(
                  (exclusion) => exclusion.name === pkg.name && exclusion.version === pkg.version,
                ),
            )
            .map((pkg) => ({
              version: pkg.version,
              package: {
                name: pkg.name,
                ecosystem: "npm" as const,
              },
            })),
        },
      });

      if (!feed.data?.results) {
        return [];
      }

      const vulnIds: string[] = [];

      for (const result of feed.data.results) {
        if (!result?.vulns) {
          continue;
        }

        for (const vuln of result.vulns) {
          if (vuln.id) {
            vulnIds.push(vuln.id);
          }
        }
      }

      const vulns = await Promise.all(
        vulnIds.map((vulnId) =>
          osvGetVulnById({
            client,
            path: { id: vulnId },
          }),
        ),
      );

      const results: Bun.Security.Advisory[] = [];

      for (const vuln of vulns) {
        if (!vuln.data) {
          continue;
        }

        results.push({
          level: "fatal",
          package: vuln.data.affected?.at(0)?.package?.name ?? "unknown",
          url: `https://osv.dev/vulnerability/${vuln.data.id}`,
          description: vuln.data.summary ?? null,
        });
      }

      return results;
    },
  };
}

export const scanner: Bun.Security.Scanner = createScanner();
