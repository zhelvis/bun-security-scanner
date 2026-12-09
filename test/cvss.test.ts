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
  "a v4 attack vector override value out of range":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:Q",
  "a v4 impact override value out of range":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MVC:Z",
  "a v4 complexity override value out of range":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAT:Q",
  "a v4 safety override value out of range":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:Q",
  "a v4 impact metric carrying a value only the safety override may take":
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
  "a v2 metric inside a v3 vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CI:H",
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

  /**
   * The environmental overrides and the Threat metrics are part of the v4 base calculation, so a
   * vector that names them must not score as if it had been left them out.
   */
  describe("applies the v4 metrics beyond the base set", () => {
    const base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    const scores: [string, number][] = [
      ["", 9.3],
      ["/MAV:N", 9.3],
      ["/MAV:P", 7],
      ["/MVC:N", 8.8],
      ["/MPR:H", 8.6],
      ["/MUI:A", 8.6],
      ["/MAT:P", 9.2],
      ["/MSC:L", 9.3],
      ["/MSI:S", 10],
      ["/MSA:S", 10],
      ["/CR:L/IR:L/AR:L", 8.9],
      ["/CR:H/IR:H/AR:H", 9.3],
      ["/E:A", 9.3],
      ["/E:P", 8.9],
      ["/E:U", 8.1],
    ];

    test.each(scores)("scores %s as the specification does", (suffix, baseScore) => {
      expect(parseCvss(`${base}${suffix}`)?.baseScore).toBe(baseScore);
    });

    test("reads the safety override even where every impact metric says zero", () => {
      const harmless = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N";

      expect(parseCvss(harmless)?.baseScore).toBe(0);
      expect(parseCvss(`${harmless}/MSA:S`)!.baseScore).toBeGreaterThan(0);
    });

    test("scores a vector whose metrics are named in no particular order", () => {
      expect(
        parseCvss("CVSS:4.0/PR:N/UI:N/AV:N/AC:L/AT:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")?.baseScore,
      ).toBe(9.3);
    });
  });

  /**
   * Metrics that take no part in the base score are accepted by name. Their values differ between
   * the tools that write vectors — one writes `E:P`, another `E:POC` — and refusing a whole vector
   * over that would cost the scan its severity for no gain.
   */
  describe("accepts what cannot change the base score", () => {
    const base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

    test.each(["", "/E:P", "/E:POC", "/E:Z", "/MAV:Q", "/CR:H/IR:M/AR:L/MAV:P", "/RL:O/RC:C"])(
      "ignores the v3 suffix %s",
      (suffix) => {
        expect(parseCvss(`${base}${suffix}`)).toEqual({
          version: "3.1",
          baseScore: 9.8,
          rating: "critical",
        });
      },
    );

    test("ignores the v4 supplemental metrics", () => {
      expect(
        parseCvss(
          "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:X/AU:Y/R:U/V:D/RE:M/U:Red",
        )?.baseScore,
      ).toBe(9.3);
    });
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

  describe("rounds the v4 score to the nearest tenth", () => {
    /**
     * The mean distance is a float, so these vectors arrive at an exact half (8.55, 5.65, 4.95) as
     * a float slightly below it. The specification rounds the half up; FIRST's own calculator does
     * not, and publishes the lower score.
     */
    test.each([
      ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H", 8.6],
      ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:L/SC:H/SI:H/SA:H", 8.6],
      ["CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:H/VI:L/VA:N/SC:L/SI:L/SA:L", 5.7],
      ["CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H", 5],
    ] as [string, number][])("scores %s as %p", (vector, baseScore) => {
      expect(parseCvss(vector)?.baseScore).toBe(baseScore);
    });
  });

  describe("rejects what it cannot score", () => {
    // Iterated over the record itself, so a case cannot be declared and silently not run.
    test.each(Object.entries(MALFORMED))("returns null for %s", (_case, vector) => {
      expect(parseCvss(vector)).toBeNull();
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

  test("treats a score below the lowest band as none", () => {
    expect(cvssRatingFor(0.05)).toBe("none");
  });

  /**
   * A rating is derived from a score, so a caller that failed to read one gets `none`. The naive
   * chain of comparisons would answer `critical` here, which in a scanner means blocking an
   * installation because a field did not parse.
   */
  test("treats a score that is not a number as no severity", () => {
    expect(cvssRatingFor(Number.NaN)).toBe("none");
  });
});

/**
 * Scores frozen against an independent implementation of the specification's arithmetic, so that
 * changing how this module computes is a decision rather than an accident. The vectors cover the
 * scores that land exactly on a tenth, the environmental overrides, the Threat metrics and both
 * versions.
 */
describe("CVSS golden vectors", () => {
  interface GoldenVector {
    readonly vector: string;
    readonly baseScore: number;
  }

  test("scores every frozen vector", async () => {
    const { vectors } = (await Bun.file(
      new URL("./fixtures/cvss-golden.json", import.meta.url),
    ).json()) as { vectors: GoldenVector[] };

    // Enough vectors that a truncated or hand-edited fixture is noticed.
    expect(vectors.length).toBeGreaterThanOrEqual(40);

    const failures: string[] = [];

    for (const { vector, baseScore } of vectors) {
      const scored = parseCvss(vector);

      if (scored?.baseScore !== baseScore) {
        failures.push(`${vector}: expected ${baseScore}, got ${scored?.baseScore}`);
      }
    }

    expect(failures).toEqual([]);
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
