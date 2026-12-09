import type { OsvSeverity, OsvSeverityType, OsvVulnerability } from "./client/types.gen";
import { parseCvss } from "./cvss";

/** Qualitative severity, one step finer than the two levels Bun prints. */
export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

/**
 * Where a severity came from, named after the OSV field that carried it, so an advisory can say who
 * called it critical.
 */
export type SeveritySource =
  | "database_specific"
  | "affected[].severity"
  | "severity[]"
  | "MAL-* record"
  | "no published severity";

export interface SeverityAssessment {
  readonly severity: Severity;
  /** How Bun should treat it, derived from {@link advisoryLevel}. */
  readonly level: "fatal" | "warn";
  readonly source: SeveritySource;
  /** The CVSS version the score came from, when a vector produced it. */
  readonly vector?: OsvSeverityType;
  /** Base score of that vector. */
  readonly baseScore?: number;
  /** The value as published, for `database_specific.severity`. */
  readonly label?: string;
}

/** The package the advisory will be attributed to: the one we asked OSV about. */
export interface SeverityTarget {
  readonly name: string;
  readonly version: string;
}

/** A severity a threshold can be set to; `unknown` is not a level of severity, so it is excluded. */
export type BlockLevel = Exclude<Severity, "unknown">;

/** What to do when no source published a severity. */
export type UnknownAction = "warn" | "fatal";

/**
 * The user's policy, which is the config file's `block` and `onUnknown` and nothing else, so the
 * config and the mapping cannot drift apart.
 *
 * `block` is the lowest severity that still stops the installation. `onUnknown` is asked only when
 * nothing published a severity: `unknown` is off the scale, so comparing it against `block` would
 * answer a question the user never asked. It warns by default, because a record OSV has not finished
 * triaging is not evidence of danger; Bun turns the warning into a hard failure in CI all the same.
 */
export interface SeverityPolicy {
  readonly block: BlockLevel;
  readonly onUnknown: UnknownAction;
}

/** What the scanner does until the config file says otherwise. */
export const DEFAULT_POLICY: SeverityPolicy = { block: "high", onUnknown: "warn" };

/** Order of trust between the CVSS versions; the newest formula a record offers wins. */
const VECTOR_PREFERENCE: readonly OsvSeverityType[] = ["CVSS_V4", "CVSS_V3", "CVSS_V2"];

/** How severe each label reads, as an ordinal so a threshold can be compared against it. */
const RANK: Record<Severity, number> = {
  unknown: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * Severity labels as the databases publish them. GitHub's scale says `MODERATE` where the CVSS
 * bands say `medium`; `NONE` is a real assessment of 0.0 rather than an absence of one, which is why
 * it is `low` and not `unknown`. Anything absent from this table is treated as no answer at all and
 * lets the next source speak.
 */
const LABELS: Record<string, Severity> = {
  critical: "critical",
  high: "high",
  moderate: "medium",
  medium: "medium",
  low: "low",
  none: "low",
};

/**
 * Turns an OSV record into a severity for the package we asked about.
 *
 * The sources are consulted in a fixed order, first answer wins:
 *
 * 1. A `MAL-*` id, which is OSV's own statement that the package is malicious. It comes first
 *    rather than last: a malicious package that happens to carry a `low` CVSS vector is still
 *    malicious, and blocking it is an invariant rather than a policy.
 * 2. `database_specific.severity`, the label the originating database reviewed and published.
 * 3. `affected[].severity` of the entry naming the package we queried — never `affected[0]`, whose
 *    package may be someone else's.
 * 4. The record's top-level `severity[]`.
 * 5. Nothing: `unknown`.
 *
 * Within a CVSS source, v4 beats v3 beats v2 even when the older vector scores higher, because the
 * newer formula is the better estimate and mixing the two by score would make the result depend on
 * which databases happened to fill a field in. The Ubuntu tracker fills the same field with a word
 * instead of a vector, and that word is read through the same label table.
 */
export function assessSeverity(
  record: OsvVulnerability,
  target: SeverityTarget,
  policy: SeverityPolicy = DEFAULT_POLICY,
): SeverityAssessment {
  const resolved = malicious(record) ??
    fromLabel(record) ??
    fromAffected(record, target) ??
    fromVectors(record.severity, "severity[]") ?? {
      severity: "unknown" as const,
      source: "no published severity" as const,
    };

  return { ...resolved, level: advisoryLevel(resolved.severity, policy) };
}

/**
 * Maps a severity onto the level Bun prints, given the policy.
 *
 * `unknown` is off the scale rather than at its bottom: there is nothing to compare against `block`,
 * so the separate answer the user gave for it decides. Defaulting that answer to `fatal` would block
 * on every record OSV has not finished triaging, which is a different failure from the one a
 * fail-closed scanner is meant to stop.
 */
export function advisoryLevel(
  severity: Severity,
  policy: SeverityPolicy = DEFAULT_POLICY,
): "fatal" | "warn" {
  if (severity === "unknown") {
    return policy.onUnknown;
  }

  return RANK[severity] >= RANK[policy.block] ? "fatal" : "warn";
}

/**
 * The line Bun prints. The summary alone would hide the only number a user needs to judge the
 * warning, so the verdict and who issued it are part of it:
 * `Prototype pollution in example-package [high, database_specific HIGH]`.
 */
export function advisoryDescription(
  summary: string | null | undefined,
  assessment: SeverityAssessment,
): string {
  const headline = summary || "Vulnerability without a summary";

  return `${headline} [${assessment.severity}, ${origin(assessment)}]`;
}

/** Who issued the verdict, and with what number. */
function origin(assessment: SeverityAssessment): string {
  const { severity, source, vector, baseScore, label } = assessment;

  if (source === "MAL-* record" || source === "no published severity") {
    return source;
  }

  // A label says what the database wrote; a CVSS entry says which vector was read and what it
  // scored. Leaving either out would make the line read like a guess.
  return source === "database_specific"
    ? `${source} ${label ?? severity}`
    : `${source} ${vector} ${baseScore?.toFixed(1) ?? label}`;
}

function malicious(record: OsvVulnerability): Omit<SeverityAssessment, "level"> | null {
  // OSV assigns MAL-* ids only to packages confirmed to carry malicious code.
  if (!record.id?.startsWith("MAL-")) {
    return null;
  }

  return { severity: "critical", source: "MAL-* record" };
}

function fromLabel(record: OsvVulnerability): Omit<SeverityAssessment, "level"> | null {
  const published = record.database_specific?.severity;

  if (typeof published !== "string") {
    return null;
  }

  const severity = LABELS[published.trim().toLowerCase()];

  return severity === undefined
    ? null
    : { severity, source: "database_specific", label: published };
}

function fromAffected(
  record: OsvVulnerability,
  target: SeverityTarget,
): Omit<SeverityAssessment, "level"> | null {
  const affected = record.affected?.find(
    (entry) => entry.package?.name === target.name && (entry.package.ecosystem ?? "npm") === "npm",
  );

  return fromVectors(affected?.severity, "affected[].severity");
}

function fromVectors(
  entries: OsvSeverity[] | undefined,
  source: "affected[].severity" | "severity[]",
): Omit<SeverityAssessment, "level"> | null {
  if (!entries) {
    return null;
  }

  for (const type of VECTOR_PREFERENCE) {
    for (const entry of entries) {
      // `typeof` rather than trusting the generated types: a score that is not a string is not a
      // vector, and the module that reads vectors is not the place to find out.
      if (entry.type !== type || typeof entry.score !== "string") {
        continue;
      }

      const scored = parseCvss(entry.score);

      if (!scored) {
        // An unreadable vector is not an answer; the next version or the next source may still be.
        continue;
      }

      return {
        // A rating of `none` is a scored 0.0: the source did assess it and found nothing to see.
        severity: scored.rating === "none" ? "low" : scored.rating,
        source,
        vector: type,
        baseScore: scored.baseScore,
      };
    }
  }

  // Ubuntu's tracker fills the same field with a word rather than a vector. It is a published
  // assessment of this entry, so reading it beats falling through to `unknown`.
  for (const entry of entries) {
    if (entry.type !== "Ubuntu" || typeof entry.score !== "string") {
      continue;
    }

    const severity = LABELS[entry.score.trim().toLowerCase()];

    if (severity !== undefined) {
      return { severity, source, vector: entry.type, label: entry.score };
    }
  }

  return null;
}
