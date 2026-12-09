import { describe, expect, test } from "bun:test";
import type { OsvAffected, OsvSeverity, OsvVulnerability } from "../src/client/types.gen";
import {
  advisoryDescription,
  advisoryLevel,
  assessSeverity,
  type BlockLevel,
  DEFAULT_POLICY,
  type Severity,
  type SeverityPolicy,
  type SeverityTarget,
  type UnknownAction,
} from "../src/severity";

const example: SeverityTarget = { name: "example-package", version: "1.0.0" };

/** A record whose every field is absent unless a test asks for it. */
function record(overrides: Partial<OsvVulnerability> = {}): OsvVulnerability {
  return { id: "GHSA-aaaa-aaaa-aaaa", modified: "2024-11-15T22:25:53Z", ...overrides };
}

function vector(type: "CVSS_V3" | "CVSS_V4" | "CVSS_V2", score: string): OsvSeverity {
  return { type, score };
}

const CRITICAL_V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const CRITICAL_V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
const LOW_V3 = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N";
const NONE_V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N";

/** npm's own entry, so a test about the package under scan reads without noise. */
function npm(severity: OsvSeverity[] = []): OsvAffected {
  return { package: { name: "example-package", ecosystem: "npm" }, severity };
}

describe("assessSeverity", () => {
  describe("says so when nothing published a severity", () => {
    test("an empty record", () => {
      expect(assessSeverity(record(), example)).toEqual({
        severity: "unknown",
        level: "warn",
        source: "no published severity",
      });
    });

    test.each([
      ["every source is empty", record({ severity: [], database_specific: {} })],
      ["the label is not a string", record({ database_specific: { severity: 7 } })],
      [
        "the label is a word no scale uses",
        record({ database_specific: { severity: "SEVERE" }, severity: [] }),
      ],
      ["the only entry has no type", record({ severity: [{ score: CRITICAL_V3 }] })],
      ["the only entry has no score", record({ severity: [{ type: "CVSS_V3" }] })],
      [
        "the vector does not parse",
        record({ severity: [vector("CVSS_V3", "CVSS:3.1/AV:N/AC:Q/PR:N/UI:N/S:U/C:H/I:H/A:H")] }),
      ],
      [
        "the type is not a CVSS one",
        record({ severity: [{ type: "UNSPECIFIED", score: "high" }] }),
      ],
    ])("returns unknown when %s", (_case, vuln) => {
      expect(assessSeverity(vuln, example).severity).toBe("unknown");
    });
  });

  describe("malicious packages", () => {
    test("are critical whatever they say about themselves", () => {
      const vuln = record({
        id: "MAL-2025-20690",
        database_specific: { severity: "LOW" },
        severity: [vector("CVSS_V3", LOW_V3)],
        affected: [npm([vector("CVSS_V3", LOW_V3)])],
      });

      expect(assessSeverity(vuln, example)).toEqual({
        severity: "critical",
        level: "fatal",
        source: "MAL-* record",
      });
    });

    test("are critical with no severity data at all", () => {
      expect(assessSeverity(record({ id: "MAL-2025-1" }), example)).toMatchObject({
        severity: "critical",
        level: "fatal",
      });
    });

    test("are judged by their id prefix, not by a substring", () => {
      const vuln = record({ id: "GHSA-mal-2025-1", severity: [vector("CVSS_V3", LOW_V3)] });

      expect(assessSeverity(vuln, example).source).toBe("severity[]");
    });
  });

  describe("consults the sources in order", () => {
    const three = record({
      database_specific: { severity: "HIGH" },
      severity: [vector("CVSS_V3", CRITICAL_V3)],
      affected: [npm([vector("CVSS_V3", LOW_V3)])],
    });

    test("the database label first", () => {
      expect(assessSeverity(three, example)).toMatchObject({
        severity: "high",
        source: "database_specific",
        label: "HIGH",
      });
    });

    test("the affected entry before the record", () => {
      const vuln = { ...three, database_specific: undefined };

      expect(assessSeverity(vuln, example)).toMatchObject({
        severity: "low",
        source: "affected[].severity",
        baseScore: 2.2,
      });
    });

    test("the record when the affected entry says nothing", () => {
      const vuln = { ...three, database_specific: undefined, affected: [npm()] };

      expect(assessSeverity(vuln, example)).toMatchObject({
        severity: "critical",
        source: "severity[]",
      });
    });

    test("a label no scale uses does not silence the sources below it", () => {
      const vuln = { ...three, database_specific: { severity: "SEVERE" } };

      expect(assessSeverity(vuln, example)).toMatchObject({ source: "affected[].severity" });
    });

    test("an unreadable vector does not silence the source below it", () => {
      const vuln = record({
        severity: [vector("CVSS_V3", "nonsense")],
        affected: [npm([vector("CVSS_V3", CRITICAL_V3)])],
      });

      expect(assessSeverity(vuln, example).source).toBe("affected[].severity");
    });
  });

  describe("reads the labels as the databases write them", () => {
    test.each([
      ["critical", "critical"],
      ["CRITICAL", "critical"],
      [" high ", "high"],
      ["HIGH", "high"],
      ["MODERATE", "medium"],
      ["moderate", "medium"],
      ["MEDIUM", "medium"],
      ["LOW", "low"],
      // A scored 0.0 is an assessment that there is nothing wrong, which is low rather than no answer.
      ["NONE", "low"],
    ] as [string, Severity][])("reads %p as %s", (label, severity) => {
      const assessment = assessSeverity(
        record({ database_specific: { severity: label } }),
        example,
      );

      expect(assessment.severity).toBe(severity);
      expect(assessment.source).toBe("database_specific");
      expect(assessment.label).toBe(label);
    });
  });

  describe("attributes a vector to the package it was published for", () => {
    test("reads the entry naming the queried package, not the first one", () => {
      const vuln = record({
        affected: [
          {
            package: { name: "some-dependency", ecosystem: "npm" },
            severity: [vector("CVSS_V3", CRITICAL_V3)],
          },
          npm([vector("CVSS_V3", LOW_V3)]),
        ],
      });

      expect(assessSeverity(vuln, example)).toMatchObject({
        severity: "low",
        source: "affected[].severity",
      });
    });

    test("ignores an entry for another ecosystem that names the same package", () => {
      const vuln = record({
        affected: [
          {
            package: { name: "example-package", ecosystem: "PyPI" },
            severity: [vector("CVSS_V3", CRITICAL_V3)],
          },
        ],
      });

      expect(assessSeverity(vuln, example).severity).toBe("unknown");
    });

    test("accepts an entry that leaves the ecosystem out", () => {
      const vuln = record({
        affected: [
          { package: { name: "example-package" }, severity: [vector("CVSS_V3", CRITICAL_V3)] },
        ],
      });

      expect(assessSeverity(vuln, example).severity).toBe("critical");
    });
  });

  describe("prefers the newest CVSS", () => {
    test("reads v4 when both are published", () => {
      const vuln = record({
        severity: [vector("CVSS_V3", CRITICAL_V3), vector("CVSS_V4", CRITICAL_V4)],
      });

      expect(assessSeverity(vuln, example)).toMatchObject({
        vector: "CVSS_V4",
        baseScore: 9.3,
      });
    });

    test("reads v4 even when the v3 vector scores higher", () => {
      const vuln = record({
        severity: [
          vector("CVSS_V3", CRITICAL_V3), // 9.8
          vector("CVSS_V4", "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L"), // 1.0-ish
        ],
      });

      expect(assessSeverity(vuln, example)).toMatchObject({ vector: "CVSS_V4", severity: "low" });
    });

    test("falls back to v3 when the v4 vector does not parse", () => {
      const vuln = record({
        severity: [vector("CVSS_V4", "CVSS:4.0/AV:N"), vector("CVSS_V3", CRITICAL_V3)],
      });

      expect(assessSeverity(vuln, example)).toMatchObject({ vector: "CVSS_V3", baseScore: 9.8 });
    });

    test("does not score a v2 vector, because the parser does not read v2", () => {
      const vuln = record({ severity: [vector("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P")] });

      // #6 scored v3 and v4 only. The entry is left unassessed rather than guessed at, which costs
      // the advisory its blocking power and nothing else.
      expect(assessSeverity(vuln, example)).toMatchObject({
        severity: "unknown",
        source: "no published severity",
      });
    });

    test("reads a scored zero as low rather than as no answer", () => {
      const vuln = record({ severity: [vector("CVSS_V3", NONE_V3)] });

      expect(assessSeverity(vuln, example)).toMatchObject({ severity: "low", baseScore: 0 });
    });

    test("reads the Ubuntu tracker's word, which it publishes where a vector belongs", () => {
      const vuln = record({ severity: [{ type: "Ubuntu", score: "medium" }] });

      expect(assessSeverity(vuln, example)).toMatchObject({
        severity: "medium",
        source: "severity[]",
        vector: "Ubuntu",
        label: "medium",
      });
    });
  });

  describe("applies the policy to the severity it resolved", () => {
    const low = record({ severity: [vector("CVSS_V3", LOW_V3)] });

    test("at the default policy", () => {
      expect(assessSeverity(low, example, DEFAULT_POLICY)).toMatchObject({
        severity: "low",
        level: "warn",
      });
      expect(assessSeverity(record(), example, DEFAULT_POLICY)).toMatchObject({
        severity: "unknown",
        level: "warn",
      });
    });

    test("at a stricter one", () => {
      const strict: SeverityPolicy = { block: "low", onUnknown: "fatal" };

      expect(assessSeverity(low, example, strict)).toMatchObject({
        severity: "low",
        level: "fatal",
      });
      expect(assessSeverity(record(), example, strict)).toMatchObject({
        severity: "unknown",
        level: "fatal",
      });
    });

    test("a malicious record blocks whatever the policy says about unknowns", () => {
      const lenient: SeverityPolicy = { block: "critical", onUnknown: "warn" };

      expect(assessSeverity(record({ id: "MAL-2025-1" }), example, lenient)).toMatchObject({
        severity: "critical",
        level: "fatal",
      });
    });
  });
});

describe("advisoryLevel", () => {
  const policy = (block: BlockLevel, onUnknown: UnknownAction = "warn"): SeverityPolicy => ({
    block,
    onUnknown,
  });

  describe("at the default policy, which blocks from high", () => {
    test.each([
      ["critical", "fatal"],
      ["high", "fatal"],
      ["medium", "warn"],
      ["low", "warn"],
    ] as const)("%s is %s", (severity, level) => {
      expect(advisoryLevel(severity)).toBe(level);
    });
  });

  test.each([
    ["critical", "critical"],
    ["low", "high"],
    ["medium", "medium"],
  ] as const)("blocking from %s, %s is fatal", (block, severity) => {
    expect(advisoryLevel(severity, policy(block))).toBe("fatal");
  });

  test.each([
    ["critical", "high"],
    ["high", "medium"],
    ["medium", "low"],
  ] as const)("blocking from %s, %s only warns", (block, severity) => {
    expect(advisoryLevel(severity, policy(block))).toBe("warn");
  });

  test("every severity blocks once the threshold is at the bottom", () => {
    for (const severity of ["critical", "high", "medium", "low"] as const) {
      expect(advisoryLevel(severity, policy("low"))).toBe("fatal");
    }
  });

  describe("an unknown severity", () => {
    test("warns by default, because a record nobody triaged is not evidence of danger", () => {
      expect(advisoryLevel("unknown")).toBe("warn");
    });

    test("ignores the threshold, which has nothing to compare it against", () => {
      for (const block of ["critical", "high", "medium", "low"] as const) {
        expect(advisoryLevel("unknown", policy(block, "warn"))).toBe("warn");
      }
    });

    test("blocks when the user asked for no gaps", () => {
      expect(advisoryLevel("unknown", policy("high", "fatal"))).toBe("fatal");
    });
  });
});

describe("advisoryDescription", () => {
  const assessed = (severity: Parameters<typeof assessSeverity>[0], target = example) =>
    advisoryDescription("Prototype pollution", assessSeverity(severity, target));

  test("names the label for a database verdict", () => {
    expect(assessed(record({ database_specific: { severity: "MODERATE" } }))).toBe(
      "Prototype pollution [medium, database_specific MODERATE]",
    );
  });

  test("names the vector and its score for a published CVSS", () => {
    expect(assessed(record({ severity: [vector("CVSS_V4", CRITICAL_V4)] }))).toBe(
      "Prototype pollution [critical, severity[] CVSS_V4 9.3]",
    );
  });

  test("names where a vector was published for", () => {
    expect(assessed(record({ affected: [npm([vector("CVSS_V3", LOW_V3)])] }))).toBe(
      "Prototype pollution [low, affected[].severity CVSS_V3 2.2]",
    );
  });

  test("names the record type for a malicious package", () => {
    expect(assessed(record({ id: "MAL-2025-20690" }))).toBe(
      "Prototype pollution [critical, MAL-* record]",
    );
  });

  test("says there is no severity rather than inventing one", () => {
    expect(assessed(record())).toBe("Prototype pollution [unknown, no published severity]");
  });

  test("keeps a line printable when the summary is missing", () => {
    expect(
      advisoryDescription(undefined, {
        severity: "unknown",
        level: "warn",
        source: "no published severity",
      }),
    ).toBe("Vulnerability without a summary [unknown, no published severity]");
  });
});
