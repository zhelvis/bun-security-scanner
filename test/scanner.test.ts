import { describe, expect, test } from "bun:test";
import { createScanner } from "../src/index";
import { OsvError } from "../src/osv";
import { createOsvMock, loadFixture, packageFixture, vulnerabilityFixture } from "./helpers/osv";
import { rejection } from "./helpers/rejection";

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

  test("attributes the advisory to the queried package", async () => {
    const mock = createOsvMock({
      batch: [{ results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] }] }],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
          // The record blames a different package than the one we asked about.
          affectedPackage: "some-dependency",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(advisories).toHaveLength(1);
    expect(advisories[0]?.package).toBe("example-package");
  });

  test("skips withdrawn vulnerabilities", async () => {
    const mock = createOsvMock({
      batch: [
        { results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }, { id: "GHSA-bbbb-bbbb-bbbb" }] }] },
      ],
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
          withdrawn: "2025-01-01T00:00:00Z",
        }),
        "GHSA-bbbb-bbbb-bbbb": vulnerabilityFixture({
          id: "GHSA-bbbb-bbbb-bbbb",
          package: "example-package",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(advisories).toHaveLength(1);
    expect(advisories[0]?.url).toBe("https://osv.dev/vulnerability/GHSA-bbbb-bbbb-bbbb");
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

  test("fails closed when the batch response carries no results", async () => {
    const mock = createOsvMock({ batch: [{}] });

    const failure = await rejection(
      createScanner({ fetch: mock.fetch, osv: { maxRetries: 0 } }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    );

    // A response we cannot read is not a clean project.
    expect(failure).toBeInstanceOf(OsvError);
    expect(String(failure)).toMatch(/no results/);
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

  test("reports a vulnerability shared by two packages once per package", async () => {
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

    const advisories = await createScanner({ fetch: mock.fetch }).scan({
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("other-package", "1.0.0"),
      ],
    });

    expect(mock.vulnCalls()).toHaveLength(1);
    expect(advisories.map((advisory) => advisory.package).sort()).toEqual([
      "example-package",
      "other-package",
    ]);
  });

  test("queries a package once when Bun lists it twice", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" }] },
            { vulns: [] },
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
      packages: [
        packageFixture("example-package", "1.0.0"),
        packageFixture("example-package", "1.0.0"),
        packageFixture("other-package", "1.0.0"),
      ],
    });

    // The duplicate is collapsed before the request, so it is neither queried nor reported twice.
    expect(mock.batchCalls()[0]?.body).toEqual({
      queries: [
        { version: "1.0.0", package: { name: "example-package", ecosystem: "npm" } },
        { version: "1.0.0", package: { name: "other-package", ecosystem: "npm" } },
      ],
    });
    expect(advisories).toHaveLength(1);
  });

  test("skips vulnerabilities the detail lookup cannot resolve", async () => {
    const mock = createOsvMock({
      batch: [
        {
          results: [
            {
              vulns: [
                { id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z" },
                { id: "GHSA-404-404-404", modified: "2024-11-15T22:25:53Z" },
              ],
            },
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

  test("follows next_page_token for the query that returned it", async () => {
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
    expect(advisories.map((advisory) => advisory.package).sort()).toEqual([
      "example-package",
      "example-package",
      "other-package",
    ]);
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

  test("fails closed when the OSV API is unavailable", async () => {
    const mock = createOsvMock({ status: 500 });

    const failure = await rejection(
      createScanner({ fetch: mock.fetch, osv: { maxRetries: 0 } }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    );

    expect(failure).toBeInstanceOf(OsvError);
    expect((failure as OsvError).context).toBe("POST /v1/querybatch");
    expect(String(failure)).toMatch(/OSV request failed/);
  });

  test("fails closed when a vulnerability lookup fails", async () => {
    const mock = createOsvMock({
      batch: [{ results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] }] }],
      vulnerabilityStatus: 500,
    });

    const failure = await rejection(
      createScanner({ fetch: mock.fetch, osv: { maxRetries: 0 } }).scan({
        packages: [packageFixture("example-package", "1.0.0")],
      }),
    );

    expect(failure).toBeInstanceOf(OsvError);
    expect((failure as OsvError).context).toBe("GET /v1/vulns/GHSA-aaaa-aaaa-aaaa");
  });

  test("recovers from a transient OSV failure without failing the install", async () => {
    const mock = createOsvMock({
      batch: [{ results: [{ vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }] }] }],
      vulnerabilityFailures: 1,
      failureStatus: 429,
      vulnerabilities: {
        "GHSA-aaaa-aaaa-aaaa": vulnerabilityFixture({
          id: "GHSA-aaaa-aaaa-aaaa",
          package: "example-package",
        }),
      },
    });

    const advisories = await createScanner({ fetch: mock.fetch, osv: { retryDelayMs: 0 } }).scan({
      packages: [packageFixture("example-package", "1.0.0")],
    });

    expect(mock.vulnCalls()).toHaveLength(2);
    expect(advisories.map((advisory) => advisory.package)).toEqual(["example-package"]);
  });
});
