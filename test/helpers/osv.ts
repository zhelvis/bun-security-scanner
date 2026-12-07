import type { OsvVulnerability } from "../../src/client/types.gen";

export interface OsvCall {
  url: string;
  method: string;
  body?: Record<string, unknown>;
}

export interface OsvMockOptions {
  /**
   * Responses for `POST /v1/querybatch`, consumed in request order. One entry
   * per batch request, which is how pagination is exercised.
   */
  batch?: unknown[];
  /**
   * Payload returned for *every* batch request. Used to simulate a token that
   * never ends without queueing a thousand pages.
   */
  batchAlways?: unknown;
  /** Records returned by `GET /v1/vulns/{id}`, keyed by vulnerability id. */
  vulnerabilities?: Record<string, unknown>;
  /** When set, every request answers with this status to simulate an outage. */
  status?: number;
  /** When set, `GET /v1/vulns/{id}` answers with this status. */
  vulnerabilityStatus?: number;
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

/**
 * Fetch replacement that answers OSV calls from fixtures instead of the network.
 */
export function createOsvMock(options: OsvMockOptions = {}): OsvMock {
  const calls: OsvCall[] = [];
  const queue = [...(options.batch ?? [{ results: [] }])];

  const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
    // The generated client hands `fetch` a prepared Request, so url/method/body
    // are read from it rather than from the init object.
    const request =
      typeof input === "string" || input instanceof URL ? new Request(input, init) : input;
    const url = new URL(request.url);
    const rawBody = await request.clone().text();
    const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined;

    calls.push({ url: url.href, method: request.method, body });

    if (options.status && options.status >= 400) {
      return Response.json(
        { code: options.status, message: "OSV unavailable" },
        { status: options.status },
      );
    }

    if (url.pathname === BATCH_PATH) {
      if (options.batchAlways !== undefined) {
        return Response.json(options.batchAlways);
      }

      return Response.json(queue.shift() ?? { results: [] });
    }

    if (url.pathname.startsWith(VULN_PATH)) {
      if (options.vulnerabilityStatus && options.vulnerabilityStatus >= 400) {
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
 * Loads a fixture from `test/fixtures`. Re-read on every call, so tests never
 * share mutable objects.
 */
export async function loadFixture<T>(name: string): Promise<T> {
  return (await Bun.file(new URL(`../fixtures/${name}`, import.meta.url)).json()) as T;
}

/**
 * Minimal vulnerability record for cases where the payload itself is not the
 * subject of the test. Real records live in `test/fixtures`.
 */
export function vulnerabilityFixture(input: {
  id: string;
  package: string;
  summary?: string;
  /** Overrides `affected[0].package.name`, which may differ from the queried package. */
  affectedPackage?: string;
  withdrawn?: string;
}): OsvVulnerability {
  return {
    id: input.id,
    modified: "2024-11-15T22:25:53Z",
    summary: input.summary ?? `Security issue in ${input.package}`,
    ...(input.withdrawn ? { withdrawn: input.withdrawn } : {}),
    affected: [
      {
        package: {
          name: input.affectedPackage ?? input.package,
          ecosystem: "npm",
        },
      },
    ],
  };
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
