import { describe, expect, test } from "bun:test";
import type { V1Query } from "../src/client/types.gen";
import {
  createOsvClient,
  DETAIL_CONCURRENCY,
  MAX_PAGES_PER_QUERY,
  MAX_QUERIES_PER_REQUEST,
  OsvError,
  type OsvClientOptions,
} from "../src/osv";
import { createOsvMock, vulnerabilityFixture, type OsvCall, type OsvMock } from "./helpers/osv";
import { rejection } from "./helpers/rejection";

const BATCH = "POST /v1/querybatch";

function query(name: string, version = "1.0.0"): V1Query {
  return { version, package: { name, ecosystem: "npm" } };
}

function idsOf(vulns: Array<{ id?: string }>): string[] {
  return vulns.map((vuln) => vuln.id ?? "");
}

function sentQueries(call: OsvCall | undefined): V1Query[] {
  return (call?.body as { queries?: V1Query[] } | undefined)?.queries ?? [];
}

/** Client without retries or timeouts, so failure tests fail on the first attempt. */
function client(mock: OsvMock, options: OsvClientOptions = {}) {
  return createOsvClient({ fetch: mock.fetch, maxRetries: 0, requestTimeoutMs: 0, ...options });
}

/** Client with the production retry policy and a collapsed backoff, so the tests stay fast. */
function retryingClient(mock: OsvMock, options: OsvClientOptions = {}) {
  return createOsvClient({ fetch: mock.fetch, requestTimeoutMs: 0, retryDelayMs: 0, ...options });
}

/** Asserts the rejection is an OSV failure about `context` and hands back its message. */
function osvError(failure: unknown, context: string): string {
  expect(failure).toBeInstanceOf(OsvError);
  expect((failure as OsvError).context).toBe(context);

  return (failure as OsvError).message;
}

describe("queryBatch", () => {
  test("aligns results with the order of the queries", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] },
            {},
            { vulns: [{ id: "GHSA-bbbb-bbbb-bbbb" }, { id: "GHSA-cccc-cccc-cccc" }] },
          ],
        },
      ],
    });

    const results = await client(mock).queryBatch([query("a"), query("b"), query("c")]);

    expect(results.map(idsOf)).toEqual([
      ["GHSA-aaaa-aaaa-aaaa"],
      [],
      ["GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc"],
    ]);
  });

  test("re-sends only the queries that returned a next_page_token", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }], next_page_token: "page-2" },
            { vulns: [{ id: "GHSA-bbbb-bbbb-bbbb" }] },
          ],
        },
        { results: [{ vulns: [{ id: "GHSA-cccc-cccc-cccc" }] }] },
      ],
    });

    const results = await client(mock).queryBatch([query("a"), query("b")]);
    const batches = mock.batchCalls();

    expect(batches).toHaveLength(2);
    expect(sentQueries(batches[1])).toEqual([{ ...query("a"), page_token: "page-2" }]);
    expect(results.map(idsOf)).toEqual([
      ["GHSA-aaaa-aaaa-aaaa", "GHSA-cccc-cccc-cccc"],
      ["GHSA-bbbb-bbbb-bbbb"],
    ]);
  });

  test("keeps paging while a query keeps returning tokens", async () => {
    const mock = createOsvMock({
      batchAlways: (request) => ({
        results: [{ vulns: [{ id: `A${request}` }], next_page_token: `token-${request}` }],
      }),
    });

    const failure = await rejection(client(mock).queryBatch([query("a")]));

    // A brand new token every page is legal, so only the page budget stops it.
    expect(osvError(failure, BATCH)).toMatch(/next_page_token/);
    expect(mock.batchCalls()).toHaveLength(MAX_PAGES_PER_QUERY);
  });

  test("rejects when the cursor stops advancing", async () => {
    const mock = createOsvMock({
      batchAlways: { results: [{ vulns: [{ id: "A" }], next_page_token: "stuck" }] },
    });

    const failure = await rejection(client(mock).queryBatch([query("a")]));

    // Caught by the repeated token, long before the page budget.
    expect(osvError(failure, BATCH)).toMatch(/repeated next_page_token/);
    expect(mock.batchCalls()).toHaveLength(2);
  });

  test("splits the input into requests OSV accepts", async () => {
    const queries = Array.from({ length: MAX_QUERIES_PER_REQUEST + 1 }, (_, index) =>
      query(`package-${index}`),
    );
    const mock = createOsvMock({
      batch: [
        { results: Array.from({ length: MAX_QUERIES_PER_REQUEST }, () => ({ vulns: [] })) },
        { results: [{ vulns: [{ id: "GHSA-last-last-last" }] }] },
      ],
    });

    const results = await client(mock).queryBatch(queries);
    const batches = mock.batchCalls();

    expect(batches).toHaveLength(2);
    expect(sentQueries(batches[0])).toHaveLength(MAX_QUERIES_PER_REQUEST);
    expect(sentQueries(batches[1])).toEqual([query(`package-${MAX_QUERIES_PER_REQUEST}`)]);
    expect(results).toHaveLength(MAX_QUERIES_PER_REQUEST + 1);
    expect(results[0]).toEqual([]);
    expect(results[MAX_QUERIES_PER_REQUEST]).toEqual([{ id: "GHSA-last-last-last" }]);
  });

  test("rejects a response without results instead of reporting a clean project", async () => {
    const mock = createOsvMock({ batch: [{}] });

    const failure = await rejection(client(mock).queryBatch([query("a")]));

    expect(osvError(failure, BATCH)).toMatch(/no results/);
  });

  test("rejects a response with fewer results than queries", async () => {
    const mock = createOsvMock({ batch: [{ results: [] }] });

    const failure = await rejection(client(mock).queryBatch([query("a"), query("b")]));

    expect(osvError(failure, BATCH)).toMatch(/expected 2 results, got 0/);
  });

  test("rejects an empty 200 body instead of reporting a clean project", async () => {
    const mock = createOsvMock({ emptyBatchBody: true });

    const failure = await rejection(client(mock).queryBatch([query("a")]));

    expect(osvError(failure, BATCH)).toMatch(/no results/);
  });

  test("rejects when the batch request fails", async () => {
    const mock = createOsvMock({ status: 500 });

    const failure = await rejection(client(mock).queryBatch([query("a")]));

    expect(osvError(failure, BATCH)).toMatch(/HTTP 500/);
    expect(mock.batchCalls()).toHaveLength(1);
  });

  test("retries a transient batch failure and succeeds", async () => {
    const mock = createOsvMock({
      batchFailures: 2,
      failureStatus: 429,
      batch: [{ results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] }] }],
    });

    const results = await retryingClient(mock).queryBatch([query("a")]);

    expect(mock.batchCalls()).toHaveLength(3);
    expect(results.map(idsOf)).toEqual([["GHSA-aaaa-aaaa-aaaa"]]);
  });

  test("fails closed once the retries are exhausted", async () => {
    const mock = createOsvMock({ status: 503 });

    const failure = await rejection(retryingClient(mock).queryBatch([query("a")]));

    expect(osvError(failure, BATCH)).toMatch(/HTTP 503/);
    expect(mock.batchCalls()).toHaveLength(3); // first attempt plus the default two retries
  });

  test("times out a request that never completes", async () => {
    const mock = createOsvMock({ hang: true });

    const failure = await rejection(
      client(mock, { requestTimeoutMs: 20 }).queryBatch([query("a")]),
    );

    expect(osvError(failure, BATCH)).toMatch(/no response/);
    expect(mock.batchCalls()).toHaveLength(1);
  });
});

describe("getVulnerabilities", () => {
  test("fetches each id once", async () => {
    const mock = createOsvMock({
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({ id: "GHSA-aaaa-aaaa-aaaa", package: "a" }),
      },
    });

    const records = await client(mock).getVulnerabilities([
      "GHSA-aaaa-aaaa-aaaa",
      "GHSA-aaaa-aaaa-aaaa",
      "GHSA-aaaa-aaaa-aaaa",
    ]);

    expect(mock.vulnCalls()).toHaveLength(1);
    expect([...records.keys()]).toEqual(["GHSA-aaaa-aaaa-aaaa"]);
  });

  test("fetches more ids than the worker pool allows at once", async () => {
    const ids = Array.from({ length: DETAIL_CONCURRENCY * 2 + 5 }, (_, index) => `GHSA-${index}`);
    const mock = createOsvMock({
      vulnerabilities: Object.fromEntries(
        ids.map((id) => [id, vulnerabilityFixture({ id, package: "a" })]),
      ),
    });

    const records = await client(mock).getVulnerabilities(ids);

    expect(mock.vulnCalls()).toHaveLength(ids.length);
    expect(records.size).toBe(ids.length);
  });

  test("omits records OSV no longer serves", async () => {
    const mock = createOsvMock({
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({ id: "GHSA-aaaa-aaaa-aaaa", package: "a" }),
      },
    });

    const records = await client(mock).getVulnerabilities([
      "GHSA-aaaa-aaaa-aaaa",
      "GHSA-404-404-404",
    ]);

    expect([...records.keys()]).toEqual(["GHSA-aaaa-aaaa-aaaa"]);
    expect(mock.vulnCalls()).toHaveLength(2);
  });

  test("rejects when a detail request fails", async () => {
    const mock = createOsvMock({
      vulnerabilities: { A: vulnerabilityFixture({ id: "A", package: "a" }) },
      vulnerabilityStatus: 500,
    });

    const failure = await rejection(client(mock).getVulnerabilities(["A"]));

    expect(osvError(failure, "GET /v1/vulns/A")).toMatch(/HTTP 500/);
  });

  test("rejects a record that is not a vulnerability object", async () => {
    const mock = createOsvMock({ vulnerabilities: { A: "not an object" } });

    const failure = await rejection(client(mock).getVulnerabilities(["A"]));

    expect(osvError(failure, "GET /v1/vulns/A")).toMatch(/HTTP 200/);
  });

  test("stops requesting ids once one of them failed", async () => {
    const ids = Array.from({ length: DETAIL_CONCURRENCY * 3 }, (_, index) => `GHSA-${index}`);
    const mock = createOsvMock({ vulnerabilityStatus: 503 });

    await rejection(client(mock).getVulnerabilities(ids));

    // The whole queue would be 30 requests; the workers must give up after the first round.
    expect(mock.vulnCalls().length).toBeLessThan(ids.length);
  });

  test("retries a transient detail failure and succeeds", async () => {
    const mock = createOsvMock({
      vulnerabilities: { A: vulnerabilityFixture({ id: "A", package: "a" }) },
      vulnerabilityFailures: 2,
      failureStatus: 429,
    });

    const records = await retryingClient(mock).getVulnerabilities(["A"]);

    expect(mock.vulnCalls()).toHaveLength(3);
    expect([...records.keys()]).toEqual(["A"]);
  });

  test("makes no request for an empty id list", async () => {
    const mock = createOsvMock();

    const records = await client(mock).getVulnerabilities([]);

    expect(records.size).toBe(0);
    expect(mock.calls).toEqual([]);
  });
});
