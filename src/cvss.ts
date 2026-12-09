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
 * incomplete base metric set, an unknown metric, a repeated metric, or a value this version does
 * not define for a metric that takes part in the score — and never throws, because OSV data is not
 * validated and a malformed vector must degrade to "no severity", not to a failed scan.
 *
 * Only the base score is computed. Metrics outside the base set are accepted by name and ignored,
 * which is what lets a full vector from a real advisory still score; their values are not checked,
 * because no value of, say, a v3 temporal metric can move the base score. A metric that *does*
 * take part in the score is checked strictly: an environmental override with a nonsense value is a
 * vector this module refuses rather than one it scores as if the override were absent.
 *
 * In v4 the Threat metrics (`E`, `CR`, `IR`, `AR`) and the safety overrides (`MSI`, `MSA`) are part
 * of the documented base calculation and are applied, along with every `M`-prefixed override.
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

/**
 * Maps a numeric score onto the qualitative rating used by the scanner.
 *
 * The bands are the specification's: `none` 0.0, `low` 0.1-3.9, `medium` 4.0-6.9, `high` 7.0-8.9,
 * `critical` 9.0-10.0. Anything that is not a usable number — `NaN` from a caller that parsed
 * advisory data, for instance — is `none`, never `critical`: a rating is derived from a score, so
 * a score that does not exist carries no severity.
 */
export function cvssRatingFor(score: number): CvssRating {
  if (!(score >= LOWEST_LOW)) {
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

/** The lowest score the specification still calls `low`. */
const LOWEST_LOW = 0.1;

const VERSION_PREFIXES: Record<string, CvssVersion> = {
  "CVSS:3.0": "3.0",
  "CVSS:3.1": "3.1",
  "CVSS:4.0": "4.0",
};

/**
 * Values accepted for one metric name. `null` accepts any non-empty value: the metric is defined by
 * this version but plays no part in the base score, so its value is not this module's business.
 */
type ValueDomain = readonly string[] | null;

/**
 * Metric names per version and the values they accept.
 *
 * Anything absent from the table is not a metric of that version, which is what makes a v3 metric
 * inside a v4 vector, or a v2 name such as `CI` inside a v3 vector, unusable.
 */
let metricTables: Record<CvssVersion, ReadonlyMap<string, ValueDomain>> | undefined;

function metricTable(version: CvssVersion): ReadonlyMap<string, ValueDomain> {
  metricTables ??= {
    "3.0": accepted(V3_BASE_METRICS, V3_OTHER_NAMES),
    "3.1": accepted(V3_BASE_METRICS, V3_OTHER_NAMES),
    "4.0": accepted({ ...V4_BASE_METRICS, ...V4_SCORED_OTHER_METRICS }, V4_OTHER_NAMES),
  };

  return metricTables[version];
}

/**
 * The lookup for one version: `metrics` gives the values each metric must choose from, `byName`
 * lists the metrics the version defines but the base score never reads.
 */
function accepted(
  metrics: Record<string, readonly string[]>,
  byName: readonly string[],
): ReadonlyMap<string, ValueDomain> {
  const table = new Map<string, ValueDomain>();

  for (const [name, values] of Object.entries(metrics)) {
    table.set(name, values);
  }

  for (const name of byName) {
    table.set(name, null);
  }

  return table;
}

/**
 * v3 temporal and environmental metric names.
 *
 * None of them reaches the base score, so they are accepted by name and their values are left
 * alone: one tool writes `E:P` where another writes `E:POC`, and no value of theirs can move the
 * score, so nothing is gained by refusing a whole vector over one. `CI`, `II` and `AI` are absent
 * on purpose — they are v2 environmental names, and a vector carrying them under a v3 prefix is not
 * a v3 vector.
 */
const V3_OTHER_NAMES = [
  "E",
  "RL",
  "RC",
  "CR",
  "IR",
  "AR",
  "MAV",
  "MAC",
  "MPR",
  "MUI",
  "MS",
  "MC",
  "MI",
  "MA",
] as const;

/** v4 supplemental metric names; they only feed the supplemental score, which is not computed. */
const V4_OTHER_NAMES = ["S", "AU", "R", "V", "RE", "U"] as const;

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

  const known = metricTable(version);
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
    const domain = known.get(name);

    // An unknown metric, a repeated metric or an empty value is not a vector that can be scored.
    if (domain === undefined || !value || metrics.has(name)) {
      return null;
    }

    // A metric that takes part in the score must name one of its defined values; anything else
    // would be scored as if it had been left out, which is a wrong answer rather than no answer.
    if (domain !== null && !domain.includes(value)) {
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
  for (const name of Object.keys(V3_BASE_METRICS)) {
    if (!metrics.has(name)) {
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

/**
 * Metrics the v4 base calculation reads beyond the base set: the Threat metrics and every
 * environmental override. Their values are validated, because each of them can move the score.
 */
const V4_SCORED_OTHER_METRICS = {
  E: ["X", "A", "P", "U"],
  CR: ["X", "H", "M", "L"],
  IR: ["X", "H", "M", "L"],
  AR: ["X", "H", "M", "L"],
  MAV: ["X", "N", "A", "L", "P"],
  MAC: ["X", "L", "H"],
  MAT: ["X", "N", "P"],
  MPR: ["X", "N", "L", "H"],
  MUI: ["X", "N", "P", "A"],
  MVC: ["X", "H", "L", "N"],
  MVI: ["X", "H", "L", "N"],
  MVA: ["X", "H", "L", "N"],
  MSC: ["X", "H", "L", "N"],
  // Only the two safety overrides reach a value the base metrics themselves cannot take: `S`.
  MSI: ["X", "S", "H", "L", "N"],
  MSA: ["X", "S", "H", "L", "N"],
} as const satisfies Record<string, readonly string[]>;

/**
 * Severity rank of every metric value the base calculation reads, as used to measure how far a
 * vector sits below the highest severity vector of its MacroVector. `S` appears on the
 * subsequent-system metrics because the safety override `MSI:S`/`MSA:S` reaches them, and `E` is
 * here so that "the value a scored metric defines" has a single source: the table is the same one
 * FIRST's calculator carries, and `E` takes part in the MacroVector rather than in the distance.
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
  E: { A: 0.0, P: 0.1, U: 0.2 },
};

/** Severity rank of a metric value, or `undefined` when the metric does not define that value. */
function levelOf(metric: string, value: string): number | undefined {
  return V4_LEVELS[metric]?.[value];
}

/**
 * What a Threat metric that is Not Defined stands for: the worst case, which is the only reading
 * that cannot make a vulnerability look safer than its author intended. Metrics absent from this
 * table have no fallback, because a base metric is never absent from a vector that gets this far.
 */
const V4_THREAT_DEFAULTS: Record<string, string> = {
  E: "A",
  CR: "H",
  IR: "H",
  AR: "H",
};

/** The equivalence groups the interpolation walks over. */
type V4GroupKey = "eq1" | "eq2" | "eq3eq6" | "eq4" | "eq5";

/** Metric groups the interpolation walks; the score is reduced by their mean proportional distance. */
const V4_DISTANCE_GROUPS: readonly {
  key: V4GroupKey;
  index: number;
  metrics: readonly string[];
}[] = [
  { key: "eq1", index: 0, metrics: ["AV", "PR", "UI"] },
  { key: "eq2", index: 1, metrics: ["AC", "AT"] },
  { key: "eq3eq6", index: 2, metrics: ["VC", "VI", "VA", "CR", "IR", "AR"] },
  { key: "eq4", index: 3, metrics: ["SC", "SI", "SA"] },
  { key: "eq5", index: 4, metrics: [] },
];

/** Position of the group's digit in the MacroVector. */
const V4_GROUP_INDEX = Object.fromEntries(
  V4_DISTANCE_GROUPS.map((group) => [group.key, group.index]),
) as Record<V4GroupKey, number>;

/** Deepest level each MacroVector digit can reach, so a step down never invents one. */
const V4_MAX_LEVEL = [2, 1, 2, 2, 2, 1] as const;

const V4_IMPACT_METRICS = ["VC", "VI", "VA", "SC", "SI", "SA"] as const;

/**
 * CVSS v4.0 base score, computed the way the specification prescribes: the MacroVector the vector
 * belongs to gives the score of its highest severity vector, then the score is pulled down by the
 * mean proportional distance to the next lower MacroVector of each equivalence group.
 */
function baseScore4(metrics: Map<string, string>): number | null {
  for (const name of Object.keys(V4_BASE_METRICS)) {
    if (!metrics.has(name)) {
      return null;
    }
  }

  const effective = effectiveValues4(metrics);

  if (effective === null) {
    return null;
  }

  // A vulnerability that harms nothing scores zero, whatever the exploitability metrics say.
  if (V4_IMPACT_METRICS.every((name) => effective.get(name) === "N")) {
    return 0;
  }

  const macro = macroVector4(effective);
  const score = CVSS4_MACRO_VECTOR_SCORES[macro];

  if (score === undefined) {
    return null;
  }

  const eq3 = Number(macro.charAt(2));
  const eq6 = Number(macro.charAt(5));
  const distances = severityDistances4(macro, effective);

  let meanTotal = 0;
  let groups = 0;

  for (const group of V4_DISTANCE_GROUPS) {
    const lower = nextLowerMacro(macro, group.key, eq3, eq6);
    const next = lower === null ? undefined : CVSS4_MACRO_VECTOR_SCORES[lower];
    const depth = depth4(group.key, macro);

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

  return roundTo1(clamp(adjusted, 0, 10));
}

/**
 * A base metric is replaced by its modified (environmental) value when one is defined; Threat
 * metrics fall back to their worst case, which is what "Not Defined" means in v4. A metric with
 * neither a value nor a fallback cannot be scored, and `null` says so rather than guessing.
 */
function effectiveValues4(metrics: Map<string, string>): Map<string, string> | null {
  const effective = new Map<string, string>();

  for (const name of [...Object.keys(V4_BASE_METRICS), ...Object.keys(V4_THREAT_DEFAULTS)]) {
    const modified = metrics.get(`M${name}`);
    const value = modified !== undefined && modified !== "X" ? modified : metrics.get(name);
    const resolved = value === undefined || value === "X" ? V4_THREAT_DEFAULTS[name] : value;

    // A value the metric does not define would be measured as `NaN`, which is how a nonsense
    // override used to slip through as a plausible score.
    if (resolved === undefined || levelOf(name, resolved) === undefined) {
      return null;
    }

    effective.set(name, resolved);
  }

  return effective;
}

/** The six equivalence-group levels the vector belongs to. */
function macroVector4(effective: ReadonlyMap<string, string>): string {
  const value = (metric: string) => effective.get(metric) ?? "";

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

  // Safety is only reachable through the environmental overrides MSI:S / MSA:S, which the effective
  // values already carry; "S" is not a value the base metrics themselves can take.
  let eq4: number;

  if (value("SI") === "S" || value("SA") === "S") {
    eq4 = 0;
  } else if (value("SC") === "H" || value("SI") === "H" || value("SA") === "H") {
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
  macro: string,
  effective: ReadonlyMap<string, string>,
): Record<V4GroupKey, number> {
  const empty: Record<V4GroupKey, number> = { eq1: 0, eq2: 0, eq3eq6: 0, eq4: 0, eq5: 0 };

  for (const reference of referenceVectors(macro)) {
    const accumulated = { ...empty };
    let reachable = true;

    for (const { key, metrics } of V4_DISTANCE_GROUPS) {
      for (const metric of metrics) {
        const scored = levelOf(metric, effective.get(metric) ?? "");
        const highest = levelOf(metric, reference[metric] ?? "");
        const distance =
          scored === undefined || highest === undefined ? Number.NaN : scored - highest;

        if (!(distance >= 0)) {
          reachable = false;
          break;
        }

        accumulated[key] += distance;
      }

      if (!reachable) {
        break;
      }
    }

    // Any composition of maxima that the vector reaches is a valid reference point, so the
    // distances of a rejected candidate must never leak into the result.
    if (reachable) {
      return accumulated;
    }
  }

  // No composition of maxima is above the vector. Every value that gets this far is validated, so
  // the tables make this unreachable; without a reference point there is nothing to measure
  // against, and the MacroVector score stands on its own.
  return empty;
}

/**
 * Every way of combining one maximum from each equivalence group, as parsed metric values. The
 * compositions belong to the MacroVector rather than to the vector being scored, so they are built
 * once per MacroVector and reused.
 */
let compositions: Map<string, readonly Record<string, string>[]> | undefined;

function referenceVectors(macro: string): readonly Record<string, string>[] {
  compositions ??= new Map();

  const cached = compositions.get(macro);

  if (cached) {
    return cached;
  }

  const maxima = [
    CVSS4_EQUIVALENCE_MAXIMA[`eq1:${macro.charAt(0)}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq2:${macro.charAt(1)}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq3:${macro.charAt(2)}:${macro.charAt(5)}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq4:${macro.charAt(3)}`] ?? [],
    CVSS4_EQUIVALENCE_MAXIMA[`eq5:${macro.charAt(4)}`] ?? [],
  ];

  const built = combinations(maxima).map(parseMetricPairs);

  compositions.set(macro, built);

  return built;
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

function parseMetricPairs(vector: string): Record<string, string> {
  const metrics: Record<string, string> = {};

  for (const part of vector.split("/")) {
    if (!part) {
      continue;
    }

    const separator = part.indexOf(":");

    if (separator > 0) {
      metrics[part.slice(0, separator)] = part.slice(separator + 1);
    }
  }

  return metrics;
}

/**
 * The MacroVector one level less severe along one equivalence group, or `null` when there is none.
 *
 * EQ3 and EQ6 move together: their levels are constrained, so some single-step moves do not exist
 * and the pair either has two candidates, from which the higher scoring one wins, or none.
 */
function nextLowerMacro(macro: string, group: V4GroupKey, eq3: number, eq6: number): string | null {
  if (group === "eq3eq6") {
    if (eq3 === 0 && eq6 === 0) {
      // Both directions are one level down; the calculator keeps the higher scoring one.
      const left = stepDown(macro, 5);
      const right = stepDown(macro, 2);

      return (CVSS4_MACRO_VECTOR_SCORES[left ?? ""] ?? -1) >
        (CVSS4_MACRO_VECTOR_SCORES[right ?? ""] ?? -1)
        ? left
        : right;
    }

    if (eq3 === 1 && eq6 === 0) {
      return stepDown(macro, 5);
    }

    // (2,1) can only step down along both digits at once, which is not a MacroVector at all, and
    // (2,0) does not exist. Either way the group has no lower MacroVector.
    return eq3 === 2 ? null : stepDown(macro, 2);
  }

  return stepDown(macro, V4_GROUP_INDEX[group]);
}

/** The MacroVector with the digit at `index` one level less severe, or `null` past its last level. */
function stepDown(macro: string, index: number): string | null {
  const level = Number(macro.charAt(index)) + 1;
  const last = V4_MAX_LEVEL[index];

  // An index outside the table has no level to step down to, which is the same answer as being at
  // the last one already.
  if (last === undefined || level > last) {
    return null;
  }

  return `${macro.slice(0, index)}${level}${macro.slice(index + 1)}`;
}

/** Depth of one equivalence group of a MacroVector, in the same severity steps as the distances. */
function depth4(group: V4GroupKey, macro: string): number | undefined {
  const key =
    group === "eq3eq6"
      ? `eq3eq6:${macro.charAt(2)}:${macro.charAt(5)}`
      : `${group}:${macro.charAt(V4_GROUP_INDEX[group])}`;
  const depth = CVSS4_EQUIVALENCE_DEPTHS[key];

  return depth === undefined ? undefined : depth * 0.1;
}

/** How far below a tie the intermediate v4 arithmetic may drift before the tie stops counting. */
const V4_TIE_TOLERANCE = 1e-9;

/**
 * Rounds to the nearest tenth, halves away from zero, which is how the specification finishes the
 * v4 score.
 *
 * The mean distance is a float, so an exact tie such as 8.55 arrives as 8.549999999999999 and the
 * obvious `Math.round(value * 10) / 10` sends it down to 8.5; FIRST's own calculator does that and
 * publishes the lower of the two scores. The tolerance keeps the tie where the specification puts
 * it. Scores come out of this function already clamped, so `value` is never negative.
 */
function roundTo1(value: number): number {
  const scaled = value * 10;
  const floor = Math.floor(scaled);

  return (scaled - floor >= 0.5 - V4_TIE_TOLERANCE ? floor + 1 : floor) / 10;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}
