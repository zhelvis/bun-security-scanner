import { describe, expect, test } from "bun:test";
import { createScanner } from "../src/index";
import { createOsvMock, loadFixture, packageFixture, vulnerabilityFixture } from "./helpers/osv";

describe("scan", () => {
  test("queries OSV for every package with the npm ecosystem", async () => {
    const mock = createOsvMock({ batch: [{ results: [{}, {}] }] });

    await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("clean-package", "2.0.0"),
      ],
    });

    const batches = mock.batchCalls();

    expect(batches).toHaveLength(1);
    expect(batches[0]?.method).toBe("POST");
    expect(batches[0]?.url).toBe("https://api.osv.dev/v1/querybatch");
    expect(batches[0]?.body).toEqual({
      queries: [
        { version: "1.0.0", package: { name: "example-package", ecosystem: "npm" } },
        { version: "2.0.0", package: { name: "clean-package", ecosystem: "npm" } },
      ],
    });
  });

  test("returns an advisory for a vulnerable package", async () => {
    const mock = createOsvMock({
      batch: [await loadFixture("querybatch.json")],
      vulnerabilities: {
        "GHSA-5mg8-w22w-w3hm": await loadFixture("vuln-ghsa.json"),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("clean-package", "2.0.0"),
      ],
    });

    expect(advisories).toEqual([
      {
        // Every OSV hit is fatal until severity assessment lands in #2.
        level: "fatal",
        package: "example-package",
        url: "https://osv.dev/vulnerability/GHSA-5mg8-w22w-w3hm",
        description: "Prototype pollution in example-package",
      },
    ]);
  });

  test("reports malicious packages that carry no severity data", async () => {
    const mock = createOsvMock({
      batch: [
        { results: [{ vulns: [{ id: "MAL-2025-20690", modified: "2025-06-01T00:00:00Z" }] }] },
      ],
      vulnerabilities: {
        "MAL-2025-20690": await loadFixture("vuln-mal.json"),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "9.9.9")],
    });

    expect(advisories).toHaveLength(1);
    expect(advisories[0]?.package).toBe("example-package");
    expect(advisories[0]?.description).toBe("Malicious code in example-package");
  });

  test("returns no advisories when OSV reports nothing", async () => {
    const mock = createOsvMock({ batch: [{ results: [{}, {}] }] });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("clean-package", "2.0.0"),
        packageFixture("other-package", "3.0.0"),
      ],
    });

    expect(advisories).toEqual([]);
    expect(mock.vulnCalls()).toEqual([]);
  });

  test("returns no advisories when the batch response is missing", async () => {
    const mock = createOsvMock({ batch: [{}] });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(advisories).toEqual([]);
  });

  test("looks up every reported vulnerability", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" }] },
            { vulns: [{ id: "GHSA-bbbb-bbbb-bbbb", modified: "2024-11-15T22:25:53Z" }] },
          ],
        },
      ],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
        }),
        "GHSA-bbbb-bbbb-bbbb": vulnerabilityFixture({
          id: "GHSA-bbbb-bbbb-bbbb",
          package: "other-package",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("other-package", "1.0.0"),
      ],
    });

    expect(advisories.map((advisory) => advisory.package).sort()).toEqual([
      "example-package",
      "other-package",
    ]);
    expect(
      mock
        .vulnCalls()
        .map((call) => new URL(call.url).pathname)
        .sort(),
    ).toEqual(["/v1/vulns/GHSA-aaaa-aaaa-aaaa", "/v1/vulns/GHSA-bbbb-bbbb-bbbb"]);
  });

  test("skips vulnerabilities the detail lookup cannot resolve", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" }] },
            { vulns: [{ id: "GHSA-404-404-404", modified: "2024-11-15T22:25:53Z" }] },
          ],
        },
      ],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(advisories).toHaveLength(1);
    expect(advisories[0]?.package).toBe("example-package");
  });

  // TODO(#1): enable once querybatch follows next_page_token.
  test.skip("follows next_page_token for the query that returned it", async () => {
    const mock = createOsvMock({
      batch: [
        await loadFixture("querybatch-paginated.json"),
        await loadFixture("querybatch-page-2.json"),
      ],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
        }),
        "GHSA-bbbb-bbbb-bbbb": vulnerabilityFixture({
          id: "GHSA-bbbb-bbbb-bbbb",
          package: "other-package",
        }),
        "GHSA-cccc-cccc-cccc": vulnerabilityFixture({
          id: "GHSA-cccc-cccc-cccc",
          package: "example-package",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("other-package", "1.0.0"),
      ],
    });

    const batches = mock.batchCalls();

    expect(advisories).toHaveLength(3);
    // The second request re-sends only the query that had a token.
    expect(batches).toHaveLength(2);
    expect(batches[1]?.body).toEqual({
      queries: [
        {
          version: "1.0.0",
          package: { name: "example-package", ecosystem: "npm" },
          page_token: "page-2-token",
        },
      ],
    });
  });

  // TODO(#1): OSV/network errors must block installation instead of returning [].
  test.skip("fails closed when the OSV API is unavailable", async () => {
    const mock = createOsvMock({ status: 500 });

    expect(
      createScanner({ fetch: mock.fetch }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    ).rejects.toThrow();
  });

  // TODO(#1): duplicate ids must be fetched and reported once.
  test.skip("fetches and reports a duplicate vulnerability once", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" }] },
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" }] },
          ],
        },
      ],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
        }),
      },
    });

    await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("other-package", "1.0.0"),
      ],
    });

    expect(mock.vulnCalls()).toHaveLength(1);
  });
});
