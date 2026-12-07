import { createClient } from "./client/client";
import { osvGetVulnById, osvQueryAffectedBatch } from "./client/sdk.gen";
import type { OsvVulnerability, V1Query } from "./client/types.gen";

const OSV_BASE_URL = "https://api.osv.dev";

const BATCH_CONTEXT = "POST /v1/querybatch";
const VULN_CONTEXT = "GET /v1/vulns";

/** OSV answers `too many queries` (HTTP 400) above this many queries per request. */
export const MAX_QUERIES_PER_REQUEST = 1000;

/**
 * Pages a single query may walk before the scan is abandoned.
 *
 * OSV pages {@link https://google.github.io/osv.dev/post-v1-querybatch/#pagination roughly 1 000
 * records per query} and the largest response measured for one package is 861, so a real query
 * always finishes in one page. The cap only bounds a server that keeps issuing *new* tokens; a
 * server that repeats a token is caught earlier, by {@link PendingQuery.tokens}.
 */
export const MAX_PAGES_PER_QUERY = 32;

/** Parallel `GET /v1/vulns/{id}` requests. */
export const DETAIL_CONCURRENCY = 10;

/** A hung connection must block `bun install` forever, so every request is bounded by time. */
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;

/**
 * Extra attempts for transient failures — network errors, timeouts, HTTP 429 and 5xx. Without
 * them a single flake makes every installation fail, which is a heavy price for fail-closed.
 */
export const DEFAULT_MAX_RETRIES = 2;

/** Base of the exponential backoff between retries. */
export const DEFAULT_RETRY_DELAY_MS = 250;

export interface OsvClientOptions {
  /**
   * `fetch` implementation for every OSV request. Tests inject a mock here instead of
   * reaching for the network.
   */
  fetch?: typeof fetch;
  /** Per-request timeout. `0` disables it. */
  requestTimeoutMs?: number;
  /** Retries on top of the first attempt, for transient failures only. */
  maxRetries?: number;
  /** First backoff interval; each retry doubles it. */
  retryDelayMs?: number;
}

/**
 * Every OSV failure surfaces as this error, which rejects `scan()` and therefore cancels the
 * installation. {@link OsvError.context} says which call broke, so tests and users do not have to
 * match on the message.
 */
export class OsvError extends Error {
  /** API call that failed, e.g. `POST /v1/querybatch`. */
  readonly context: string;

  constructor(context: string, message: string, options?: ErrorOptions) {
    super(`OSV request failed: ${context}: ${message}`, options);
    this.name = "OsvError";
    this.context = context;
  }
}

export interface OsvClient {
  /**
   * Vulnerabilities for every query, aligned with the order of `queries`. Pages returned through
   * `next_page_token` are merged into their own query.
   */
  queryBatch(queries: V1Query[]): Promise<OsvVulnerability[][]>;
  /**
   * Records by id. Ids OSV no longer serves (HTTP 404) are omitted, because the record went stale
   * between the batch call and the lookup; any other failure rejects.
   */
  getVulnerabilities(ids: Iterable<string>): Promise<Map<string, OsvVulnerability>>;
}

interface PendingQuery {
  /** Index of the original query the results belong to. */
  index: number;
  query: V1Query;
  /**
   * Tokens already served for this query. A token that comes back a second time means the cursor
   * stopped advancing, so continuing would loop forever and grow `collected` without bound.
   */
  tokens: Set<string>;
}

/** Shape the generated client settles with; it reports failures instead of throwing. */
interface OsvResponse<T> {
  data?: T;
  error?: unknown;
  response?: Response;
}

function describeError(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }

  if (typeof error === "string") {
    return error;
  }

  if (typeof error === "object" && error !== null) {
    // OSV answers failures with an `RpcStatus` body: `{ code, message }`.
    const status = error as { message?: unknown };

    if (typeof status.message === "string") {
      return status.message;
    }
  }

  return String(error);
}

function osError(context: string, result: OsvResponse<unknown>, note?: string): OsvError {
  const status = result.response ? `HTTP ${result.response.status}` : "no response";
  const detail = `${status}: ${describeError(result.error)}`;

  return new OsvError(context, note ? `${detail} (${note})` : detail, {
    cause: result.error,
  });
}

/**
 * Failed before the API answered, so a retry can succeed: the request never got a response
 * (DNS, reset, timeout) or the server is temporarily unable to serve it.
 */
function isTransient(result: OsvResponse<unknown>): boolean {
  if (!result.response) {
    return true;
  }

  return result.response.status === 429 || result.response.status >= 500;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export function createOsvClient(options: OsvClientOptions = {}): OsvClient {
  const {
    fetch: fetchImpl = globalThis.fetch,
    requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  } = options;

  const client = createClient({ baseUrl: OSV_BASE_URL, fetch: fetchImpl });

  /**
   * Sends one request, retrying transient failures. The caller receives a successful response or
   * an {@link OsvError}; `acceptable` is the escape hatch for statuses that are a valid answer
   * rather than a failure, and never retried. `note` is appended to the error message to say
   * which page or chunk was being fetched.
   */
  async function attempt<T>(
    context: string,
    send: (signal: AbortSignal | undefined) => Promise<OsvResponse<T>>,
    acceptable?: (result: OsvResponse<T>) => boolean,
    note?: string,
  ): Promise<OsvResponse<T>> {
    for (let round = 0; ; round += 1) {
      const signal = requestTimeoutMs > 0 ? AbortSignal.timeout(requestTimeoutMs) : undefined;
      const result = await send(signal);

      if (!result.error || acceptable?.(result)) {
        return result;
      }

      if (!isTransient(result) || round >= maxRetries) {
        throw osError(context, result, note);
      }

      await sleep(retryDelayMs * 2 ** round);
    }
  }

  async function queryBatch(queries: V1Query[]): Promise<OsvVulnerability[][]> {
    const collected: OsvVulnerability[][] = queries.map(() => []);

    for (let offset = 0; offset < queries.length; offset += MAX_QUERIES_PER_REQUEST) {
      let pending: PendingQuery[] = queries
        .slice(offset, offset + MAX_QUERIES_PER_REQUEST)
        .map((query, position) => ({ index: offset + position, query, tokens: new Set<string>() }));

      let pages = 0;

      while (pending.length > 0) {
        if (pages >= MAX_PAGES_PER_QUERY) {
          throw new OsvError(
            BATCH_CONTEXT,
            `kept returning next_page_token after ${MAX_PAGES_PER_QUERY} pages, aborting instead of looping forever`,
          );
        }

        pages += 1;

        const note = `page ${pages} of the chunk starting at query ${offset}`;

        const { data } = await attempt(
          BATCH_CONTEXT,
          (signal) =>
            osvQueryAffectedBatch({
              client,
              body: { queries: pending.map((entry) => entry.query) },
              signal,
            }),
          undefined,
          note,
        );

        const returned = data?.results;

        // OSV guarantees one result per query, in input order, so anything else means the answer
        // is unusable. Accepting it would report a broken response as "no vulnerabilities".
        if (!returned) {
          throw new OsvError(
            BATCH_CONTEXT,
            `response carried no results for ${pending.length} queries (${note}): ${JSON.stringify(data)}`,
          );
        }

        if (returned.length !== pending.length) {
          throw new OsvError(
            BATCH_CONTEXT,
            `expected ${pending.length} results, got ${returned.length} (${note})`,
          );
        }

        const next: PendingQuery[] = [];

        for (const [position, entry] of pending.entries()) {
          const page = returned[position];

          if (!page) {
            throw new OsvError(
              BATCH_CONTEXT,
              `no result for query ${entry.index} at position ${position}`,
            );
          }

          const bucket = collected[entry.index];

          if (!bucket) {
            throw new OsvError(BATCH_CONTEXT, `no accumulator for query ${entry.index}`);
          }

          bucket.push(...(page.vulns ?? []));

          if (!page.next_page_token) {
            continue;
          }

          if (entry.tokens.has(page.next_page_token)) {
            throw new OsvError(
              BATCH_CONTEXT,
              `repeated next_page_token ${JSON.stringify(page.next_page_token)} for query ${entry.index}, aborting instead of looping forever`,
            );
          }

          entry.tokens.add(page.next_page_token);

          next.push({
            index: entry.index,
            tokens: entry.tokens,
            query: { ...entry.query, page_token: page.next_page_token },
          });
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
    let aborted = false;

    const workers = Array.from(
      { length: Math.min(DETAIL_CONCURRENCY, unique.length) },
      async (): Promise<void> => {
        try {
          while (!aborted) {
            const id = unique[cursor];
            cursor += 1;

            if (id === undefined) {
              return;
            }

            const result = await attempt(
              `${VULN_CONTEXT}/${id}`,
              (signal) => osvGetVulnById({ client, path: { id }, signal }),
              // A record OSV no longer serves is stale data, not a reason to block the install.
              (response) => response.response?.status === 404,
            );

            if (result.response?.status === 404) {
              continue;
            }

            if (!result.data) {
              throw new OsvError(
                `${VULN_CONTEXT}/${id}`,
                "answered with neither a record nor an error",
              );
            }

            found.set(id, result.data);
          }
        } catch (cause) {
          // Stop the siblings instead of letting them walk the whole queue after the scan failed.
          aborted = true;
          throw cause;
        }
      },
    );

    await Promise.all(workers);

    return found;
  }

  return { queryBatch, getVulnerabilities };
}
