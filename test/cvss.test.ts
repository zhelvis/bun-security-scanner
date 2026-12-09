import { describe, expect, test } from "bun:test";
import { cvssRatingFor, parseCvss, type CvssRating } from "../src/cvss";
import { CVSS4_EQUIVALENCE_MAXIMA, CVSS4_MACRO_VECTOR_SCORES } from "../src/cvss-v4-tables";

interface VectorScore {
  readonly vector: string;
  readonly score: number;
}

function ratingOf(score: number): CvssRating {
  return score <= 0
    ? "none"
    : score < 4
      ? "low"
      : score < 7
        ? "medium"
        : score < 9
          ? "high"
          : "critical";
}

/** Vectors that carry no score, keyed by the reason they are unusable. */
const MALFORMED: Record<string, string> = {
  empty: "",
  "whitespace only": "   ",
  "no version prefix": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "CVSS v2": "CVSS:2.0/AV:N/Au:N/C:P/I:P/A:P",
  "an unknown version": "CVSS:5.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "prefix without metrics": "CVSS:3.1/",
  "a v3 vector missing a base metric": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
  "a v3 vector without Scope": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H",
  "a v3 metric value out of range": "CVSS:3.1/AV:N/AC:X/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "a duplicated v3 metric": "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "a metric v3 does not define": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/FOO:BAR",
  "PR:U, which is not a base metric value": "CVSS:3.1/AV:N/AC:L/PR:U/UI:N/S:U/C:H/I:H/A:H",
  "PR:U while Scope is Changed": "CVSS:3.1/AV:N/AC:L/PR:U/UI:N/S:C/C:H/I:H/A:H",
  "a v4 vector missing a base metric": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
  "a v4 threat metric value out of range":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z",
  "v3 metrics inside a v4 vector":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/FOO:BAR",
  "a truncated vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A",
  "a bare word": "not-a-vector",
};

/**
 * Vectors and base scores as published by NVD (https://api.nvd.nist.gov). NVD scores CVSS with
 * FIRST's own algorithm, so these are independent expected values for the v3 formulas. The set is
 * spread over scope, privileges, attack vector and complexity.
 */
const V3_VECTORS: VectorScore[] = [
  { vector: "CVSS:3.1/AV:A/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", score: 4.3 },
  { vector: "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", score: 8.3 },
  { vector: "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:L/I:H/A:H", score: 8.9 },
  { vector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", score: 5.2 },
  { vector: "CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", score: 6.8 },
  { vector: "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", score: 3.1 },
  { vector: "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N", score: 3.5 },
  { vector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", score: 4.3 },
  { vector: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H", score: 7.6 },
  { vector: "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", score: 8.2 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", score: 4.8 },
  { vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", score: 9 },
  { vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", score: 8.8 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", score: 5.4 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", score: 6.1 },
  { vector: "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:L", score: 4.1 },
  { vector: "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", score: 6.7 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", score: 6.5 },
  { vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L", score: 5.6 },
  { vector: "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 6.4 },
  { vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", score: 5.5 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", score: 6.5 },
  { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", score: 7.3 },
  { vector: "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 6.8 },
];

/**
 * The same for CVSS v4.0, spread over attack vector, exploit maturity, the safety overrides and
 * the score bands. These vectors carry the threat, environmental and supplemental metrics that
 * real advisory data includes.
 */
const V4_VECTORS: VectorScore[] = [
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:H/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 7.2,
  },
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 5,
  },
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 9,
  },
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 8.6,
  },
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 2.1,
  },
  {
    vector:
      "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 5.3,
  },
  {
    vector:
      "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:H/VA:H/SC:L/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 5.6,
  },
  {
    vector:
      "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 9.3,
  },
  {
    vector:
      "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 8.5,
  },
  {
    vector:
      "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 1.8,
  },
  {
    vector:
      "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 5.7,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N/E:A/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:Red",
    score: 8.8,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 9.3,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 7.3,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 2.1,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 5.8,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:N/R:U/V:D/RE:L/U:Green",
    score: 6.3,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 9.3,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:U/V:X/RE:M/U:Clear",
    score: 8.4,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 2.1,
  },
  {
    vector:
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 6.9,
  },
  {
    vector:
      "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
    score: 7,
  },
];

describe("parseCvss", () => {
  test.each(V3_VECTORS)("scores the v3 vector %s", ({ vector, score }) => {
    expect(parseCvss(vector)).toEqual({
      version: "3.1",
      baseScore: score,
      rating: ratingOf(score),
    });
  });

  test.each(V4_VECTORS)("scores the v4 vector %s", ({ vector, score }) => {
    expect(parseCvss(vector)?.baseScore).toBe(score);
    expect(parseCvss(vector)?.version).toBe("4.0");
  });

  test("scores the canonical v3.1 vectors", () => {
    // The scores are the ones NVD publishes for these vectors.
    const cases: [string, number, CvssRating][] = [
      ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"],
      ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8, "high"],
      ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"],
      ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, "critical"],
      ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"],
    ];

    for (const [vector, baseScore, rating] of cases) {
      expect(parseCvss(vector)).toEqual({ version: "3.1", baseScore, rating });
    }
  });

  test("scores a v3.0 vector", () => {
    expect(parseCvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toEqual({
      version: "3.0",
      baseScore: 9.8,
      rating: "critical",
    });
  });

  test("scores a v4 vector that lists only its base metrics", () => {
    expect(parseCvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toEqual({
      version: "4.0",
      baseScore: 9.3,
      rating: "critical",
    });
  });

  test("ignores a trailing slash and surrounding whitespace", () => {
    const score = parseCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")?.baseScore;

    expect(parseCvss("  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/  ")?.baseScore).toBe(score);
  });

  test("keeps the temporal and environmental metrics of a full v3 vector out of the base score", () => {
    expect(parseCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C")?.baseScore).toBe(
      9.8,
    );
    expect(
      parseCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:M/AR:L/MAV:P")?.baseScore,
    ).toBe(9.8);
  });

  test("applies the v4 threat metrics", () => {
    const base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

    expect(parseCvss(`${base}/E:U`)?.baseScore).toBeLessThan(parseCvss(`${base}/E:P`)!.baseScore);
    expect(parseCvss(`${base}/E:P`)!.baseScore).toBeLessThanOrEqual(parseCvss(base)!.baseScore);
  });

  test("applies the v4 safety overrides", () => {
    const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N";

    expect(parseCvss(`${vector}/MSI:S`)!.baseScore).toBeGreaterThan(parseCvss(vector)!.baseScore);
  });

  test("scores a vector with no impact as zero", () => {
    expect(parseCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toEqual({
      version: "3.1",
      baseScore: 0,
      rating: "none",
    });
    expect(parseCvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")).toEqual({
      version: "4.0",
      baseScore: 0,
      rating: "none",
    });
  });

  describe("rejects what it cannot score", () => {
    test.each([
      "empty",
      "whitespace only",
      "no version prefix",
      "CVSS v2",
      "an unknown version",
      "prefix without metrics",
      "a v3 vector missing a base metric",
      "a v3 vector without Scope",
      "a v3 metric value out of range",
      "a duplicated v3 metric",
      "a metric v3 does not define",
      "PR:U, which is not a base metric value",
      "a v4 vector missing a base metric",
      "a v4 threat metric value out of range",
      "v3 metrics inside a v4 vector",
      "a truncated vector",
      "a bare word",
    ])("returns null for %s", (caseName) => {
      expect(parseCvss(MALFORMED[caseName])).toBeNull();
    });

    test("returns null for a value that is not a string", () => {
      expect(parseCvss(null)).toBeNull();
      expect(parseCvss(undefined)).toBeNull();
    });
  });
});

describe("cvssRatingFor", () => {
  test.each([
    [0, "none"],
    [0.1, "low"],
    [3.9, "low"],
    [4, "medium"],
    [6.9, "medium"],
    [7, "high"],
    [8.9, "high"],
    [9, "critical"],
    [10, "critical"],
  ] as [number, CvssRating][])("maps %p to %s", (score, rating) => {
    expect(cvssRatingFor(score)).toBe(rating);
  });

  test("treats a score below zero as none", () => {
    expect(cvssRatingFor(-1)).toBe("none");
  });
});

describe("CVSS v4.0 MacroVectors", () => {
  /**
   * The composition of the equivalence group maxima is, by construction, the highest severity vector
   * of a MacroVector, so it has a severity distance of zero and must score exactly the score the
   * table publishes for that MacroVector. This pins the tables against the scorer.
   */
  test("every MacroVector scores as its table entry", () => {
    const failures: string[] = [];

    for (const [macro, expected] of Object.entries(CVSS4_MACRO_VECTOR_SCORES)) {
      const [eq1, eq2, eq3, eq4, eq5, eq6] = macro.split("");
      const composed = [
        CVSS4_EQUIVALENCE_MAXIMA[`eq1:${eq1}`]?.[0],
        CVSS4_EQUIVALENCE_MAXIMA[`eq2:${eq2}`]?.[0],
        CVSS4_EQUIVALENCE_MAXIMA[`eq3:${eq3}:${eq6}`]?.[0],
        CVSS4_EQUIVALENCE_MAXIMA[`eq4:${eq4}`]?.[0],
        CVSS4_EQUIVALENCE_MAXIMA[`eq5:${eq5}`]?.[0],
      ];

      if (composed.some((part) => part === undefined)) {
        failures.push(`${macro}: no highest severity vector defined for ${macro}`);
        continue;
      }

      const selected: Record<string, string> = Object.fromEntries(
        (composed as string[])
          .join("")
          .split("/")
          .filter(Boolean)
          .map((pair) => pair.split(":") as [string, string]),
      );

      // Threat metrics the maxima do not name are Not Defined, which the scorer reads as worst case.
      for (const metric of ["CR", "IR", "AR", "MSI", "MSA"]) {
        selected[metric] ??= "X";
      }

      // Safety is only reachable through MSI/MSA, and "S" is not a legal base value for SI and SA.
      if (eq4 === "0") {
        selected.MSI = "S";
        selected.MSA = "S";
        selected.SI = "H";
        selected.SA = "H";
      }

      const vector = `CVSS:4.0/${Object.entries(selected)
        .map(([metric, value]) => `${metric}:${value}`)
        .join("/")}`;
      const actual = parseCvss(vector)?.baseScore;

      if (actual !== expected) {
        failures.push(`${macro}: expected ${expected}, got ${actual} for ${vector}`);
      }
    }

    expect(failures).toEqual([]);
  });

  test("the tables cover the whole MacroVector space without impossible entries", () => {
    const macros = Object.keys(CVSS4_MACRO_VECTOR_SCORES);

    // Three EQ1 levels, two EQ2, three EQ3, three EQ4, three EQ5, two EQ6, minus the EQ3 and EQ6
    // combinations that cannot occur: EQ3=2 means no vulnerable system is highly impacted, which
    // rules out the EQ6=0 condition that some requirement and impact are both High.
    expect(macros).toHaveLength(3 * 2 * 3 * 3 * 3 * 2 - 3 * 2 * 1 * 3 * 3);
    expect(macros.filter((macro) => macro[2] === "2" && macro[5] === "0")).toEqual([]);
    expect(macros.every((macro) => /^[0-2][01][0-2][0-2][0-2][01]$/.test(macro))).toBe(true);
  });
});
