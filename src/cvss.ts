import {
  CVSS4_EQUIVALENCE_DEPTHS,
  CVSS4_EQUIVALENCE_MAXIMA,
  CVSS4_MACRO_VECTOR_SCORES,
} from "./cvss-v4-tables";

/** CVSS versions whose vector strings this module can score. */
export type CvssVersion = "3.0" | "3.1" | "4.0";

/** Qualitative rating, thresholds taken from the FIRST specification. */
export type CvssRating = "none" | "low" | "medium" | "high" | "critical";

export interface CvssScore {
  readonly version: CvssVersion;
  /** Base score from 0.0 to 10.0, computed from the metrics in the vector. */
  readonly baseScore: number;
  readonly rating: CvssRating;
}

/**
 * Parses a CVSS vector string and scores its base metrics.
 *
 * Returns `null` for anything this module cannot score — a missing or unknown version, an
 * incomplete base metric set, an unknown metric or metric value — and never throws, because OSV
 * data is not validated and a malformed vector must degrade to "no severity", not to a failed scan.
 *
 * Only the base score is computed. Temporal, Environmental and Supplemental metrics are accepted
 * where they leave it unchanged; in v4 the Threat metrics (`E`, `CR`, `IR`, `AR`) and the safety
 * overrides (`MSI`, `MSA`) are part of the documented base calculation and are applied.
 *
 * @see https://www.first.org/cvss/specification-document
 */
export function parseCvss(vector: string | null | undefined): CvssScore | null {
  const parsed = splitVector(vector);

  if (!parsed) {
    return null;
  }

  const baseScore =
    parsed.version === "4.0" ? baseScore4(parsed.metrics) : baseScore3(parsed.metrics);

  if (baseScore === null) {
    return null;
  }

  return { version: parsed.version, baseScore, rating: cvssRatingFor(baseScore) };
}

/** Maps a numeric score onto the qualitative rating used by the scanner. */
export function cvssRatingFor(score: number): CvssRating {
  if (score <= 0) {
    return "none";
  }

  if (score < 4) {
    return "low";
  }

  if (score < 7) {
    return "medium";
  }

  if (score < 9) {
    return "high";
  }

  return "critical";
}

const VERSION_PREFIXES: Record<string, CvssVersion> = {
  "CVSS:3.0": "3.0",
  "CVSS:3.1": "3.1",
  "CVSS:4.0": "4.0",
};

/** v3 metrics beyond the base set: temporal and environmental. */
const V3_OTHER_NAMES = [
  // Temporal
  "E",
  "RL",
  "RC",
  // Environmental
  "CR",
  "IR",
  "AR",
  "CI",
  "II",
  "AI",
  "MAV",
  "MAC",
  "MPR",
  "MUI",
  "MS",
  "MC",
  "MI",
  "MA",
];

/** v4 metrics beyond the base set: threat, environmental and supplemental. */
const V4_OTHER_NAMES = [
  // Threat
  "E",
  "CR",
  "IR",
  "AR",
  // Environmental
  "MAV",
  "MAC",
  "MAT",
  "MPR",
  "MUI",
  "MVC",
  "MVI",
  "MVA",
  "MSC",
  "MSI",
  "MSA",
  // Supplemental
  "S",
  "AU",
  "R",
  "V",
  "RE",
  "U",
];

/**
 * Metric names accepted per version: base, temporal, environmental and supplemental. Only the base
 * metrics take part in the score; the rest is accepted so that a full vector from a real advisory
 * still scores, while a typo or a metric from another version makes the vector unusable.
 *
 * Built on first use because it is derived from the metric tables declared further down.
 */
let knownNames: Record<CvssVersion, ReadonlySet<string>> | undefined;

function knownNamesFor(version: CvssVersion): ReadonlySet<string> {
  knownNames ??= {
    "3.0": new Set([...Object.keys(V3_BASE_METRICS), ...V3_OTHER_NAMES]),
    "3.1": new Set([...Object.keys(V3_BASE_METRICS), ...V3_OTHER_NAMES]),
    "4.0": new Set([...Object.keys(V4_BASE_METRICS), ...V4_OTHER_NAMES]),
  };

  return knownNames[version];
}

function splitVector(
  vector: string | null | undefined,
): { version: CvssVersion; metrics: Map<string, string> } | null {
  if (typeof vector !== "string") {
    return null;
  }

  const parts = vector.trim().split("/");
  const version = VERSION_PREFIXES[parts[0] ?? ""];

  if (!version || parts.length === 1) {
    return null;
  }

  const known = knownNamesFor(version);
  const metrics = new Map<string, string>();

  for (const part of parts.slice(1)) {
    // Advisory data often ends with a slash.
    if (!part) {
      continue;
    }

    const separator = part.indexOf(":");

    if (separator <= 0) {
      return null;
    }

    const name = part.slice(0, separator);
    const value = part.slice(separator + 1);

    // A metric this version does not define, a repeated metric or an empty value is not a vector
    // that can be scored.
    if (!known.has(name) || !value || metrics.has(name)) {
      return null;
    }

    metrics.set(name, value);
  }

  return { version, metrics };
}

/* -------------------------------------------------------------------------- *
 * CVSS v3.0 / v3.1
 * -------------------------------------------------------------------------- */

const V3_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  // Second entry applies when Scope is Changed.
  PR: {
    UNCHANGED: { N: 0.85, L: 0.62, H: 0.27 },
    CHANGED: { N: 0.85, L: 0.68, H: 0.5 },
  },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

const V3_BASE_METRICS = {
  AV: ["N", "A", "L", "P"],
  AC: ["L", "H"],
  // "U" (Unknown) exists only for the environmental MPR metric, never in a base vector.
  PR: ["N", "L", "H"],
  UI: ["N", "R"],
  S: ["U", "C"],
  C: ["H", "L", "N"],
  I: ["H", "L", "N"],
  A: ["H", "L", "N"],
} as const satisfies Record<string, readonly string[]>;

/**
 * CVSS v3 base score per the specification:
 *
 * ```text
 * ISS        = 1 - ∏(1 - impact(metric))
 * Impact     = S:U ? 6.42 × ISS : 7.52 × (ISS - 0.029) - 3.25 × (ISS - 0.02)^15
 * Exploit    = 8.22 × AV × AC × PR × UI
 * BaseScore  = Impact ≤ 0 ? 0 : roundup((S:U ? 1 : 1.08) × (Impact + Exploit))
 * ```
 */
function baseScore3(metrics: Map<string, string>): number | null {
  for (const [name, values] of Object.entries(V3_BASE_METRICS)) {
    const value = metrics.get(name);

    if (!value || !(values as readonly string[]).includes(value)) {
      return null;
    }
  }

  const scope = metrics.get("S") as "U" | "C";

  const impact = (name: "C" | "I" | "A") => V3_WEIGHTS.CIA[metrics.get(name) as "H" | "L" | "N"];
  const iss = 1 - (1 - impact("C")) * (1 - impact("I")) * (1 - impact("A"));

  const score = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  if (score <= 0) {
    return 0;
  }

  const weights = V3_WEIGHTS.PR[scope === "U" ? "UNCHANGED" : "CHANGED"];

  const exploitability =
    8.22 *
    V3_WEIGHTS.AV[metrics.get("AV") as "N" | "A" | "L" | "P"] *
    V3_WEIGHTS.AC[metrics.get("AC") as "L" | "H"] *
    weights[metrics.get("PR") as "N" | "L" | "H"] *
    V3_WEIGHTS.UI[metrics.get("UI") as "N" | "R"];

  return Math.min(roundUp1((scope === "U" ? 1 : 1.08) * (score + exploitability)), 10);
}

/**
 * The specification's Roundup: the smallest number with one decimal place that is greater than or
 * equal to the argument. The intermediate scaling keeps `roundup(4.0)` at 4.0 instead of letting
 * binary floating point push it to 4.1.
 */
function roundUp1(value: number): number {
  return Math.ceil((Math.round(value * 100_000) / 100_000) * 10) / 10;
}

/* -------------------------------------------------------------------------- *
 * CVSS v4.0
 * -------------------------------------------------------------------------- */

const V4_BASE_METRICS = {
  AV: ["N", "A", "L", "P"],
  AC: ["L", "H"],
  AT: ["N", "P"],
  PR: ["N", "L", "H"],
  UI: ["N", "P", "A"],
  VC: ["H", "L", "N"],
  VI: ["H", "L", "N"],
  VA: ["H", "L", "N"],
  SC: ["H", "L", "N"],
  SI: ["H", "L", "N"],
  SA: ["H", "L", "N"],
} as const satisfies Record<string, readonly string[]>;

/** Metrics that change the v4 score beyond the base set, and the values they accept. */
const V4_THREAT_METRICS = {
  E: ["X", "A", "P", "U"],
  CR: ["X", "H", "M", "L"],
  IR: ["X", "H", "M", "L"],
  AR: ["X", "H", "M", "L"],
  MSI: ["X", "S", "H", "L", "N"],
  MSA: ["X", "S", "H", "L", "N"],
} as const satisfies Record<string, readonly string[]>;

/**
 * Severity rank of every metric value, as used to measure how far a vector sits below the highest
 * severity vector of its MacroVector. `S` appears on the subsequent-system metrics because the
 * safety override `MSI:S`/`MSA:S` reaches them.
 */
const V4_LEVELS: Record<string, Record<string, number>> = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
};

/** The equivalence groups the interpolation walks over. */
type V4GroupKey = "eq1" | "eq2" | "eq3eq6" | "eq4" | "eq5";

/** Metric groups the interpolation walks; the score is reduced by their mean proportional distance. */
const V4_DISTANCE_GROUPS: readonly { key: V4GroupKey; metrics: readonly string[] }[] = [
  { key: "eq1", metrics: ["AV", "PR", "UI"] },
  { key: "eq2", metrics: ["AC", "AT"] },
  { key: "eq3eq6", metrics: ["VC", "VI", "VA", "CR", "IR", "AR"] },
  { key: "eq4", metrics: ["SC", "SI", "SA"] },
  { key: "eq5", metrics: [] },
];

const V4_IMPACT_METRICS = ["VC", "VI", "VA", "SC", "SI", "SA"] as const;

/**
 * CVSS v4.0 base score, computed the way the specification prescribes: the MacroVector the vector
 * belongs to gives the score of its highest severity vector, then the score is pulled down by the
 * mean proportional distance to the next lower MacroVector of each equivalence group.
 */
function baseScore4(metrics: Map<string, string>): number | null {
  for (const [name, values] of Object.entries(V4_BASE_METRICS)) {
    const value = metrics.get(name);

    if (!value || !(values as readonly string[]).includes(value)) {
      return null;
    }
  }

  for (const [name, values] of Object.entries(V4_THREAT_METRICS)) {
    const value = metrics.get(name);

    if (value !== undefined && !(values as readonly string[]).includes(value)) {
      return null;
    }
  }

  // A vulnerability that harms nothing scores zero, whatever the exploitability metrics say.
  if (V4_IMPACT_METRICS.every((name) => effective4(metrics, name) === "N")) {
    return 0;
  }

  const macro = macroVector4(metrics);
  const score = CVSS4_MACRO_VECTOR_SCORES[macro];

  if (score === undefined) {
    return null;
  }

  const eq = (index: number) => Number(macro.charAt(index));
  const eq1 = eq(0);
  const eq2 = eq(1);
  const eq3 = eq(2);
  const eq4 = eq(3);
  const eq5 = eq(4);
  const eq6 = eq(5);
  const distances = severityDistances4(metrics, eq1, eq2, eq3, eq4, eq5, eq6);

  let meanTotal = 0;
  let groups = 0;

  for (const group of V4_DISTANCE_GROUPS) {
    const next = CVSS4_MACRO_VECTOR_SCORES[nextLowerMacro(macro, group.key, eq3, eq6)];
    const depth = depth4(group.key, eq1, eq2, eq3, eq4, eq5, eq6);

    // A group without a lower MacroVector has no distance to walk and does not join the mean.
    if (next === undefined || depth === undefined || depth === 0) {
      continue;
    }

    groups += 1;

    // EQ5 (Exploit Maturity) is not graded inside its MacroVector, so its proportion is always 0.
    if (group.key === "eq5") {
      continue;
    }

    meanTotal += (score - next) * (distances[group.key] / depth);
  }

  const adjusted = groups === 0 ? score : score - meanTotal / groups;

  return clamp(Math.round(adjusted * 10) / 10, 0, 10);
}

/**
 * A base metric is replaced by its modified (environmental) value when one is defined; Threat
 * metrics fall back to their worst case, which is what "Not Defined" means in v4.
 */
function effective4(metrics: Map<string, string>, metric: string): string {
  const modified = metrics.get(`M${metric}`);

  if (modified !== undefined && modified !== "X") {
    return modified;
  }

  const value = metrics.get(metric);

  if (value === undefined || value === "X") {
    return metric === "E" ? "A" : "H";
  }

  return value;
}

/** The six equivalence-group levels the vector belongs to. */
function macroVector4(metrics: Map<string, string>): string {
  const value = (metric: string) => effective4(metrics, metric);
  const anyOf = (metric: string, values: string[]) => values.includes(value(metric));

  const attackNetwork = value("AV") === "N";
  const privilegesNone = value("PR") === "N";
  const interactionNone = value("UI") === "N";

  let eq1: number;

  if (attackNetwork && privilegesNone && interactionNone) {
    eq1 = 0;
  } else if ((attackNetwork || privilegesNone || interactionNone) && value("AV") !== "P") {
    eq1 = 1;
  } else {
    eq1 = 2;
  }

  const eq2 = value("AC") === "L" && value("AT") === "N" ? 0 : 1;

  const vulnerableHigh = (metric: "VC" | "VI" | "VA") => value(metric) === "H";
  let eq3: number;

  if (vulnerableHigh("VC") && vulnerableHigh("VI")) {
    eq3 = 0;
  } else if (vulnerableHigh("VC") || vulnerableHigh("VI") || vulnerableHigh("VA")) {
    eq3 = 1;
  } else {
    eq3 = 2;
  }

  // Safety is only reachable through the environmental overrides MSI:S / MSA:S.
  const safety = metrics.get("MSI") === "S" || metrics.get("MSA") === "S";
  let eq4: number;

  if (safety) {
    eq4 = 0;
  } else if (anyOf("SC", ["H"]) || anyOf("SI", ["H"]) || anyOf("SA", ["H"])) {
    eq4 = 1;
  } else {
    eq4 = 2;
  }

  const eq5 = { A: 0, P: 1, U: 2 }[value("E")] ?? 0;

  const requirementHigh = (requirement: "CR" | "IR" | "AR", impact: "VC" | "VI" | "VA") =>
    value(requirement) === "H" && vulnerableHigh(impact);
  const eq6 =
    requirementHigh("CR", "VC") || requirementHigh("IR", "VI") || requirementHigh("AR", "VA")
      ? 0
      : 1;

  return `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
}

/**
 * Distance, in metric steps, between the vector and the highest severity vector of its MacroVector,
 * per equivalence group. The maxima of the groups are composed and the first composition that is at
 * most as severe as the vector in every metric is the reference point.
 */
function severityDistances4(
  metrics: Map<string, string>,
  eq1: number,
  eq2: number,
  eq3: number,
  eq4: number,
  eq5: number,
  eq6: number,
): Record<V4GroupKey, number> {
  const maxima = [
    CVSS4_EQUIVALENCE_MAXIMA[`eq1:${eq1}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq2:${eq2}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq3:${eq3}:${eq6}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq4:${eq4}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq5:${eq5}`] ?? [],
  ];

  for (const combination of combinations(maxima)) {
    const reference = parseMetricPairs(combination);
    const accumulated: Record<V4GroupKey, number> = { eq1: 0, eq2: 0, eq3eq6: 0, eq4: 0, eq5: 0 };
    let reachable = true;

    for (const name of Object.keys(V4_LEVELS)) {
      const metric = name as keyof typeof V4_LEVELS;
      const distance =
        (V4_LEVELS[metric]?.[effective4(metrics, metric)] ?? Number.NaN) -
        (V4_LEVELS[metric]?.[reference.get(metric) ?? ""] ?? Number.NaN);

      if (!(distance >= 0)) {
        reachable = false;
        break;
      }

      const group = V4_DISTANCE_GROUPS.find((entry) =>
        (entry.metrics as readonly string[]).includes(metric),
      );

      if (group) {
        accumulated[group.key] += distance;
      }
    }

    // Any composition of maxima that the vector reaches is a valid reference point, so the
    // distances of a rejected candidate must never leak into the result.
    if (reachable) {
      return accumulated;
    }
  }

  // No composition of maxima is above the vector, which the tables make unreachable in practice.
  // Without a reference point there is nothing to measure against.
  return { eq1: 0, eq2: 0, eq3eq6: 0, eq4: 0, eq5: 0 };
}

/** Every way of combining one maximum from each equivalence group. */
function combinations(groups: readonly string[][]): string[] {
  return groups.reduce<string[]>(
    (prefixes, group) =>
      prefixes.flatMap((prefix) =>
        group.length === 0 ? [prefix] : group.map((max) => prefix + max),
      ),
    [""],
  );
}

function parseMetricPairs(vector: string): Map<string, string> {
  const metrics = new Map<string, string>();

  for (const part of vector.split("/")) {
    if (!part) {
      continue;
    }

    const [name, value] = part.split(":");

    if (name && value) {
      metrics.set(name, value);
    }
  }

  return metrics;
}

/**
 * The MacroVector one level less severe along one equivalence group. EQ3 and EQ6 move together:
 * their levels are constrained, so some single-step moves do not exist and the pair either has two
 * candidates, from which the higher scoring one wins, or none.
 */
function nextLowerMacro(macro: string, group: string, eq3: number, eq6: number): string {
  const digits = macro.split("");
  const lower = (index: number, offset: number) =>
    `${digits.slice(0, index).join("")}${Number(digits[index]) + offset}${digits
      .slice(index + 1)
      .join("")}`;

  if (group === "eq1") {
    return lower(0, 1);
  }

  if (group === "eq2") {
    return lower(1, 1);
  }

  if (group === "eq4") {
    return lower(3, 1);
  }

  if (group === "eq5") {
    return lower(4, 1);
  }

  if (eq3 === 0 && eq6 === 0) {
    // Both directions are one level down; the calculator keeps the higher scoring one.
    const left = lower(5, 1);
    const right = lower(2, 1);

    return (CVSS4_MACRO_VECTOR_SCORES[left] ?? -1) > (CVSS4_MACRO_VECTOR_SCORES[right] ?? -1)
      ? left
      : right;
  }

  if (eq3 === 1 && eq6 === 0) {
    return lower(5, 1);
  }

  // Any remaining reachable pair (2,1) can only step down along both digits at once, which is not
  // a MacroVector at all, so the lookup misses and the group drops out of the mean.
  if (eq3 === 2 && eq6 === 1) {
    return `${digits.slice(0, 2).join("")}${eq3 + 1}${digits[3]}${digits[4]}${eq6 + 1}`;
  }

  return lower(2, 1);
}

function depth4(
  group: string,
  eq1: number,
  eq2: number,
  eq3: number,
  eq4: number,
  eq5: number,
  eq6: number,
): number | undefined {
  const depth =
    group === "eq3eq6"
      ? CVSS4_EQUIVALENCE_DEPTHS[`eq3eq6:${eq3}:${eq6}`]
      : group === "eq1"
        ? CVSS4_EQUIVALENCE_DEPTHS[`eq1:${eq1}`]
        : group === "eq2"
          ? CVSS4_EQUIVALENCE_DEPTHS[`eq2:${eq2}`]
          : group === "eq4"
            ? CVSS4_EQUIVALENCE_DEPTHS[`eq4:${eq4}`]
            : CVSS4_EQUIVALENCE_DEPTHS[`eq5:${eq5}`];

  return depth === undefined ? undefined : depth * 0.1;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}
