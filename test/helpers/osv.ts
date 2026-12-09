import type { OsvSeverity, OsvSeverityType, OsvVulnerability } from "../../src/client/types.gen";
import type { OsvHit } from "../../src/osv";

export interface OsvCall {
  url: string;
  method: string;
  body?: Record<string, unknown>;
}

/** Payload returned for every request; the argument is the 1-based request count. */
export type AlwaysResponder = Record<string, unknown> | ((request: number) => unknown);

export interface OsvMockOptions {
  /**
   * Responses for `POST /v1/querybatch`, consumed in request order. One entry per batch request,
   * which is how pagination is exercised. Asking for more requests than there are entries fails
   * the test instead of quietly answering `{ results: [] }`.
   */
  batch?: unknown[];
  /**
   * Payload returned for *every* batch request, or a function of the request count. Used to
   * simulate a token that never ends without queueing pages by hand.
   */
  batchAlways?: AlwaysResponder;
  /** Answer `POST /v1/querybatch` with `200` and an empty body, as a broken proxy would. */
  emptyBatchBody?: boolean;
  /** Records returned by `GET /v1/vulns/{id}`, keyed by vulnerability id. */
  vulnerabilities?: Record<string, unknown>;
  /** When set, every request answers with this status (>= 400) to simulate an outage. */
  status?: number;
  /** When set, `GET /v1/vulns/{id}` answers with this status (>= 400). */
  vulnerabilityStatus?: number;
  /** First N batch requests fail, to exercise retries. */
  batchFailures?: number;
  /** First N detail requests fail, to exercise retries. */
  vulnerabilityFailures?: number;
  /** Status used by the failure schedules above. Defaults to `503`. */
  failureStatus?: number;
  /** Never answer, so the request runs into its timeout. */
  hang?: boolean;
}

export interface OsvMock {
  fetch: typeof fetch;
  calls: OsvCall[];
  /** Requests to `POST /v1/querybatch`, in order. */
  batchCalls(): OsvCall[];
  /** Requests to `GET /v1/vulns/{id}`, in order. */
  vulnCalls(): OsvCall[];
}

const BATCH_PATH = "/v1/querybatch";
const VULN_PATH = "/v1/vulns/";

function assertFailureStatus(name: string, status: number | undefined): void {
  if (status !== undefined && status < 400) {
    throw new Error(`createOsvMock: ${name} must be a failure status (>= 400), got ${status}`);
  }
}

function payloadOf(responder: AlwaysResponder, request: number): unknown {
  return typeof responder === "function" ? responder(request) : responder;
}

/**
 * Fetch replacement that answers OSV calls from fixtures instead of the network.
 */
export function createOsvMock(options: OsvMockOptions = {}): OsvMock {
  assertFailureStatus("status", options.status);
  assertFailureStatus("vulnerabilityStatus", options.vulnerabilityStatus);
  assertFailureStatus("failureStatus", options.failureStatus);

  const failureStatus = options.failureStatus ?? 503;
  const calls: OsvCall[] = [];
  const queue = [...(options.batch ?? [{ results: [] }])];
  let batchRequests = 0;
  let vulnerabilityRequests = 0;

  const failure = () =>
    Response.json({ code: failureStatus, message: "OSV unavailable" }, { status: failureStatus });

  const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
    // The generated client hands `fetch` a prepared Request, so url/method/body are read from it
    // rather than from the init object.
    const request =
      typeof input === "string" || input instanceof URL ? new Request(input, init) : input;
    const url = new URL(request.url);
    const rawBody = await request.clone().text();
    const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined;

    calls.push({ url: url.href, method: request.method, body });

    if (options.hang) {
      await new Promise<never>((_resolve, reject) => {
        const rejectWithAbort = () => reject(request.signal.reason ?? new Error("aborted"));

        if (request.signal.aborted) {
          rejectWithAbort();
          return;
        }

        request.signal.addEventListener("abort", rejectWithAbort, { once: true });
      });
    }

    if (options.status !== undefined) {
      return Response.json(
        { code: options.status, message: "OSV unavailable" },
        { status: options.status },
      );
    }

    if (url.pathname === BATCH_PATH) {
      batchRequests += 1;

      if (batchRequests <= (options.batchFailures ?? 0)) {
        return failure();
      }

      if (options.emptyBatchBody) {
        return new Response("", {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (options.batchAlways !== undefined) {
        return Response.json(payloadOf(options.batchAlways, batchRequests));
      }

      const next = queue.shift();

      if (next === undefined) {
        throw new Error(
          `createOsvMock: no queued batch response left for request ${batchRequests}`,
        );
      }

      return Response.json(next);
    }

    if (url.pathname.startsWith(VULN_PATH)) {
      vulnerabilityRequests += 1;

      if (vulnerabilityRequests <= (options.vulnerabilityFailures ?? 0)) {
        return failure();
      }

      if (options.vulnerabilityStatus !== undefined) {
        return Response.json(
          { code: options.vulnerabilityStatus, message: "OSV unavailable" },
          { status: options.vulnerabilityStatus },
        );
      }

      const id = decodeURIComponent(url.pathname.slice(VULN_PATH.length));
      const record = options.vulnerabilities?.[id];

      if (!record) {
        return Response.json({ code: 5, message: `not found: ${id}` }, { status: 404 });
      }

      return Response.json(record);
    }

    return Response.json({ code: 5, message: `unexpected path: ${url.pathname}` }, { status: 404 });
  };

  return {
    // Bun's `typeof fetch` also carries `preconnect`, which the mock does not implement.
    fetch: fetchImpl as unknown as typeof fetch,
    calls,
    batchCalls: () => calls.filter((call) => new URL(call.url).pathname === BATCH_PATH),
    vulnCalls: () => calls.filter((call) => new URL(call.url).pathname.startsWith(VULN_PATH)),
  };
}

/**
 * Loads a fixture from `test/fixtures`. Re-read on every call, so tests never share mutable
 * objects.
 */
export async function loadFixture<T>(name: string): Promise<T> {
  return (await Bun.file(new URL(`../fixtures/${name}`, import.meta.url)).json()) as T;
}

let stamps = 0;

/**
 * A stamp for a fixture record, unique unless the test asks for one.
 *
 * The cache stores a record under `id` + `modified`, so fixtures that shared a stamp would answer for
 * each other: a record cached by one test would be served to a later test asking about the same id,
 * and the test would fail for a reason it does not mention. Unique by default makes a cache hit
 * something a test arranges on purpose, with `modified`.
 */
function stampFor(modified?: string): string {
  stamps += 1;

  return modified ?? new Date(Date.UTC(2024, 10, 15, 22, 25, 53) + stamps * 1000).toISOString();
}

/**
 * Minimal vulnerability record for cases where the payload itself is not the subject of the test.
 * Real records live in `test/fixtures`.
 */
export function vulnerabilityFixture(input: {
  id: string;
  package: string;
  summary?: string;
  /** Overrides `affected[0].package.name`, which may differ from the queried package. */
  affectedPackage?: string;
  withdrawn?: string;
  /** The freshness stamp the batch answer is expected to carry for this record. */
  modified?: string;
  /** Record-level `severity[]`. */
  severity?: OsvSeverity[];
  /** `severity[]` of the entry naming the queried package. */
  affectedSeverity?: OsvSeverity[];
  /** `database_specific`, where the databases publish their own `severity` label. */
  databaseSpecific?: Record<string, unknown>;
}): OsvVulnerability {
  return {
    id: input.id,
    modified: stampFor(input.modified),
    summary: input.summary ?? `Security issue in ${input.package}`,
    ...(input.withdrawn ? { withdrawn: input.withdrawn } : {}),
    ...(input.severity ? { severity: input.severity } : {}),
    ...(input.databaseSpecific ? { database_specific: input.databaseSpecific } : {}),
    affected: [
      {
        package: {
          name: input.affectedPackage ?? input.package,
          ecosystem: "npm",
        },
        ...(input.affectedSeverity ? { severity: input.affectedSeverity } : {}),
      },
    ],
  };
}

/** A CVSS `severity[]` entry, which is what every severity source other than a label carries. */
export function severityEntry(type: OsvSeverityType = "CVSS_V3", score = ""): OsvSeverity {
  return { type, score };
}

/**
 * One vulnerability as the batch answer names it. `modified` is OSV's freshness stamp, and the only
 * thing a cached record can be compared against; left out, the record is always fetched.
 */
export function hit(id: string, modified?: string): OsvHit {
  return modified === undefined ? { id } : { id, modified };
}

/** Hits for `getVulnerabilities`, written as ids when no stamp is part of the test. */
export function hits(...ids: string[]): OsvHit[] {
  return ids.map((id) => hit(id));
}

/**
 * Package as Bun passes it to `scan()`.
 */
export function packageFixture(name: string, version: string): Bun.Security.Package {
  return {
    name,
    version,
    requestedRange: `^${version}`,
    tarball: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  };
}
