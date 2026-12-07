import { describe, expect, test } from "bun:test";
import type { V1Query } from "../src/client/types.gen";
import { createOsvClient } from "../src/osv";
import { createOsvMock, vulnerabilityFixture, type OsvCall } from "./helpers/osv";
import { rejection } from "./helpers/rejection";

/** Mirrors the limit OSV enforces (`400 too many queries` above it). */
const MAX_QUERIES_PER_REQUEST = 1000;

function query(name: string, version = "1.0.0"): V1Query {
  return { version, package: { name, ecosystem: "npm" } };
}

function idsOf(vulns: Array<{ id?: string }>): string[] {
  return vulns.map((vuln) => vuln.id ?? "");
}

function sentQueries(call: OsvCall | undefined): V1Query[] {
  return (call?.body as { queries?: V1Query[] } | undefined)?.queries ?? [];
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

    const results = await createOsvClient(mock.fetch).queryBatch([
      query("a"),
      query("b"),
      query("c"),
    ]);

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

    const results = await createOsvClient(mock.fetch).queryBatch([query("a"), query("b")]);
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
      batch: [
        { results: [{ vulns: [{ id: "A1" }], next_page_token: "t2" }] },
        { results: [{ vulns: [{ id: "A2" }], next_page_token: "t3" }] },
        { results: [{ vulns: [{ id: "A3" }] }] },
      ],
    });

    const results = await createOsvClient(mock.fetch).queryBatch([query("a")]);
    const batches = mock.batchCalls();

    expect(batches).toHaveLength(3);
    expect(sentQueries(batches[1])).toEqual([{ ...query("a"), page_token: "t2" }]);
    expect(sentQueries(batches[2])).toEqual([{ ...query("a"), page_token: "t3" }]);
    expect(results.map(idsOf)).toEqual([["A1", "A2", "A3"]]);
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

    const results = await createOsvClient(mock.fetch).queryBatch(queries);
    const batches = mock.batchCalls();

    expect(batches).toHaveLength(2);
    expect(sentQueries(batches[0])).toHaveLength(MAX_QUERIES_PER_REQUEST);
    expect(sentQueries(batches[1])).toEqual([query("package-1000")]);
    expect(results).toHaveLength(MAX_QUERIES_PER_REQUEST + 1);
    expect(results[0]).toEqual([]);
    expect(results[MAX_QUERIES_PER_REQUEST]).toEqual([{ id: "GHSA-last-last-last" }]);
  });

  test("rejects instead of looping when the token never ends", async () => {
    const mock = createOsvMock({
      batchAlways: { results: [{ vulns: [{ id: "A" }], next_page_token: "stuck" }] },
    });

    const failure = await rejection(createOsvClient(mock.fetch).queryBatch([query("a")]));

    expect(String(failure)).toMatch(/next_page_token/);
  });

  test("rejects when the batch request fails", async () => {
    const mock = createOsvMock({ status: 500 });

    const failure = await rejection(createOsvClient(mock.fetch).queryBatch([query("a")]));

    expect(String(failure)).toMatch(/querybatch/);
  });
});

describe("getVulnerabilities", () => {
  test("fetches each id once", async () => {
    const mock = createOsvMock({
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({ id: "GHSA-aaaa-aaaa-aaaa", package: "a" }),
      },
    });

    const records = await createOsvClient(mock.fetch).getVulnerabilities([
      "GHSA-aaaa-aaaa-aaaa",
      "GHSA-aaaa-aaaa-aaaa",
      "GHSA-aaaa-aaaa-aaaa",
    ]);

    expect(mock.vulnCalls()).toHaveLength(1);
    expect([...records.keys()]).toEqual(["GHSA-aaaa-aaaa-aaaa"]);
  });

  test("fetches more ids than the worker pool allows at once", async () => {
    const ids = Array.from({ length: 25 }, (_, index) => `GHSA-${index}`);
    const mock = createOsvMock({
      vulnerabilities: Object.fromEntries(
        ids.map((id) => [id, vulnerabilityFixture({ id, package: "a" })]),
      ),
    });

    const records = await createOsvClient(mock.fetch).getVulnerabilities(ids);

    expect(mock.vulnCalls()).toHaveLength(25);
    expect(records.size).toBe(25);
  });

  test("omits records OSV no longer serves", async () => {
    const mock = createOsvMock({
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({ id: "GHSA-aaaa-aaaa-aaaa", package: "a" }),
      },
    });

    const records = await createOsvClient(mock.fetch).getVulnerabilities([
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

    const failure = await rejection(createOsvClient(mock.fetch).getVulnerabilities(["A"]));

    expect(String(failure)).toMatch(/vulns\/A/);
  });

  test("makes no request for an empty id list", async () => {
    const mock = createOsvMock();

    const records = await createOsvClient(mock.fetch).getVulnerabilities([]);

    expect(records.size).toBe(0);
    expect(mock.calls).toEqual([]);
  });
});
