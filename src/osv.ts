import { createClient } from "./client/client";
import { osvGetVulnById, osvQueryAffectedBatch } from "./client/sdk.gen";
import type { OsvVulnerability, V1Query, V1VulnerabilityList } from "./client/types.gen";

const OSV_BASE_URL = "https://api.osv.dev";

/** OSV answers `too many queries` (HTTP 400) above this many queries per request. */
const MAX_QUERIES_PER_REQUEST = 1000;

/** Stops a stuck `next_page_token` from looping forever. */
const MAX_PAGES_PER_QUERY = 1000;

/** Parallel `GET /v1/vulns/{id}` requests. */
const DETAIL_CONCURRENCY = 10;

export interface OsvClient {
  /**
   * Vulnerabilities for every query, aligned with the order of `queries`. Pages
   * returned through `next_page_token` are merged into their own query.
   */
  queryBatch(queries: V1Query[]): Promise<OsvVulnerability[][]>;
  /**
   * Records by id. Ids OSV no longer serves (HTTP 404) are omitted; any other
   * failure rejects.
   */
  getVulnerabilities(ids: Iterable<string>): Promise<Map<string, OsvVulnerability>>;
}

interface PendingQuery {
  /** Index of the original query the results belong to. */
  index: number;
  query: V1Query;
}

function osError(context: string, error: unknown): Error {
  const detail = error instanceof Error ? error.message : JSON.stringify(error);

  return new Error(`OSV request failed: ${context}: ${detail}`);
}

export function createOsvClient(fetchImpl: typeof fetch = globalThis.fetch): OsvClient {
  const client = createClient({ baseUrl: OSV_BASE_URL, fetch: fetchImpl });

  async function queryBatch(queries: V1Query[]): Promise<OsvVulnerability[][]> {
    const collected: OsvVulnerability[][] = queries.map(() => []);

    for (let offset = 0; offset < queries.length; offset += MAX_QUERIES_PER_REQUEST) {
      const chunk: PendingQuery[] = queries
        .slice(offset, offset + MAX_QUERIES_PER_REQUEST)
        .map((query, position) => ({ index: offset + position, query }));

      let pending = chunk;
      let pages = 0;

      while (pending.length > 0) {
        pages += 1;

        if (pages > MAX_PAGES_PER_QUERY) {
          throw new Error(
            `OSV kept returning next_page_token after ${MAX_PAGES_PER_QUERY} pages, aborting instead of looping forever`,
          );
        }

        const { data, error } = await osvQueryAffectedBatch({
          client,
          body: { queries: pending.map((entry) => entry.query) },
        });

        if (error) {
          throw osError("POST /v1/querybatch", error);
        }

        // Results come back in the order of the queries we sent, so a page is
        // matched to its query by position.
        const returned: V1VulnerabilityList[] = data?.results ?? [];
        const next: PendingQuery[] = [];

        for (const [position, entry] of pending.entries()) {
          const page = returned[position];

          if (!page) {
            continue;
          }

          if (page.vulns) {
            collected[entry.index]?.push(...page.vulns);
          }

          if (page.next_page_token) {
            next.push({
              index: entry.index,
              query: { ...entry.query, page_token: page.next_page_token },
            });
          }
        }

        pending = next;
      }
    }

    return collected;
  }

  async function getVulnerabilities(ids: Iterable<string>): Promise<Map<string, OsvVulnerability>> {
    const unique = [...new Set(ids)];
    const found = new Map<string, OsvVulnerability>();
    let cursor = 0;

    const workers = Array.from(
      { length: Math.min(DETAIL_CONCURRENCY, unique.length) },
      async () => {
        for (;;) {
          const id = unique[cursor];
          cursor += 1;

          if (id === undefined) {
            return;
          }

          const { data, error, response } = await osvGetVulnById({ client, path: { id } });

          // A record that OSV no longer serves is stale data, not a reason to
          // block the installation.
          if (response?.status === 404) {
            continue;
          }

          if (error) {
            throw osError(`GET /v1/vulns/${id}`, error);
          }

          if (data) {
            found.set(id, data);
          }
        }
      },
    );

    await Promise.all(workers);

    return found;
  }

  return { queryBatch, getVulnerabilities };
}
