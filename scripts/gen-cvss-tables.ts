/**
 * Regenerates `src/cvss-v4-tables.ts` from FIRST's reference CVSS v4.0 calculator.
 *
 * The tables are data, not code, and they are the part of the CVSS scorer nobody wants to read line
 * by line. Keeping the extraction here means the file can be reproduced from its source instead of
 * trusted: run the script, and an empty diff says the committed tables still are what the reference
 * publishes. The tests that score every MacroVector pin the result either way.
 *
 * ```sh
 * bun run generate:cvss
 * ```
 *
 * @see https://github.com/FIRSTdotorg/cvss-v4-calculator (BSD-2-Clause)
 */

const REPO = "https://raw.githubusercontent.com/FIRSTdotorg/cvss-v4-calculator/main";
const FILES = [
  { file: "cvss_lookup.js", assignment: "cvssLookup_global" },
  { file: "max_composed.js", assignment: "maxComposed" },
  { file: "max_severity.js", assignment: "maxSeverity" },
] as const;
const OUTPUT = new URL("../src/cvss-v4-tables.ts", import.meta.url);

/** MacroVector scores, keyed by their six EQ levels. */
type Lookup = Record<string, number>;

/** Highest severity vectors per equivalence group; EQ3 nests its maxima by EQ6. */
type Maxima = Record<string, Record<string, string[] | Record<string, string[]>>>;

/** Depth of each equivalence group; the EQ3/EQ6 pair nests. */
type Depths = Record<string, Record<string, number | Record<string, number>>>;

/**
 * Reads the object literal a reference file assigns.
 *
 * The files are plain browser scripts, so the literal is cut out and read as JSON after its
 * unquoted keys are quoted and its trailing commas removed. Nothing from upstream is executed.
 */
function readTable(source: string, assignment: string): unknown {
  const declared = source.indexOf(`${assignment} =`);
  const open = source.indexOf("{", declared);
  const close = source.lastIndexOf("}");

  if (declared < 0 || open < 0 || close < open) {
    throw new Error(`no object literal assigned to ${assignment}`);
  }

  const literal = source
    .slice(open, close + 1)
    .replace(/^\s*\/\/.*$/gm, "")
    .replace(/([{,]\s*)([A-Za-z_]\w*)(\s*:)/g, '$1"$2"$3')
    .replace(/([{,]\s*)(\d+)(\s*:)/g, '$1"$2"$3')
    .replace(/,(\s*[}\]])/g, "$1");

  try {
    return JSON.parse(literal);
  } catch (error) {
    throw new Error(`cannot read ${assignment}: ${String(error)}`);
  }
}

function list(vectors: readonly string[]): string {
  const items = vectors.map((vector) => `"${vector}"`);

  return items.length > 1 ? `[\n    ${items.join(",\n    ")},\n  ]` : `[${items[0] ?? ""}]`;
}

function entries<T>(table: Record<string, T> | undefined): [string, T][] {
  return Object.entries(table ?? {});
}

function macroVectorScores(lookup: Lookup): string {
  return entries(lookup)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([macro, score]) => `  "${macro}": ${score},`)
    .join("\n");
}

/**
 * The highest severity vector of each equivalence group. EQ3 nests its maxima by EQ6 — the only
 * group whose maxima depend on another group's level — and its keys say so.
 */
function maxima(composed: Maxima): string {
  const lines: string[] = [];

  for (const group of ["eq1", "eq2", "eq3", "eq4", "eq5"]) {
    for (const [level, value] of entries(composed[group])) {
      if (Array.isArray(value)) {
        lines.push(`  "${group}:${level}": ${list(value)},`);
        continue;
      }

      for (const [eq6, vectors] of entries(value)) {
        lines.push(`  "${group}:${level}:${eq6}": ${list(vectors)},`);
      }
    }
  }

  return lines.join("\n");
}

/** The depth of each equivalence group, with the nested EQ3/EQ6 pair written where it belongs. */
function depths(severity: Depths): string {
  const lines: string[] = [];

  for (const group of ["eq1", "eq2", "eq4", "eq5"]) {
    for (const [level, depth] of entries(severity[group])) {
      if (typeof depth === "number") {
        lines.push(`  "${group}:${level}": ${depth},`);
      }
    }

    if (group !== "eq2") {
      continue;
    }

    for (const [eq3, byEq6] of entries(severity.eq3eq6)) {
      if (typeof byEq6 === "number") {
        continue;
      }

      for (const [eq6, depth] of entries(byEq6)) {
        lines.push(`  "eq3eq6:${eq3}:${eq6}": ${depth},`);
      }
    }
  }

  return lines.join("\n");
}

const [lookup, composed, severity] = await Promise.all(
  FILES.map(async ({ file, assignment }) => {
    const response = await fetch(`${REPO}/${file}`);

    if (!response.ok) {
      throw new Error(`${response.status} ${response.statusText} for ${file}`);
    }

    return readTable(await response.text(), assignment);
  }),
);

const body = `// Data tables for CVSS v4.0 base scoring.
//
// Derived from FIRST's reference calculator, https://github.com/FIRSTdotorg/cvss-v4-calculator
// Copyright FIRST, Red Hat, and contributors, SPDX-License-Identifier: BSD-2-Clause.
// The tables reproduce the specification's MacroVector scores and the equivalence group
// boundaries; see https://www.first.org/cvss/specification-document ("CVSS v4.0 Scoring using
// MacroVectors and Interpolation", Tables 24-30).
//
// Generated by \`bun run generate:cvss\` from the three reference files above; do not edit by hand.

/** Score of the highest severity vector of each MacroVector, keyed by its six EQ levels. */
export const CVSS4_MACRO_VECTOR_SCORES: Record<string, number> = {
${macroVectorScores(lookup as Lookup)}
};

/**
 * Highest severity metric groups that make up a MacroVector, keyed by "eq<N>:<level>", or by
 * "eq3:<level>:<EQ6 level>" for the group whose maxima also depend on EQ6. A scored vector sits
 * below one composition of these inside its own MacroVector.
 */
export const CVSS4_EQUIVALENCE_MAXIMA: Record<string, string[]> = {
${maxima(composed as Maxima)}
};

/**
 * Depth of each equivalence group in metric steps, used to normalize the distance to the next
 * lower MacroVector.
 */
export const CVSS4_EQUIVALENCE_DEPTHS: Record<string, number> = {
${depths(severity as Depths)}
};
`;

await Bun.write(OUTPUT, body);

// Formatted like the rest of the sources, so regenerating the tables is a diff of data only.
await Bun.spawn(["bun", "run", "fmt"], { cwd: new URL("..", import.meta.url).pathname }).exited;

console.log(
  `${FILES.map(({ file }) => file).join(", ")}\n` +
    `-> ${OUTPUT.pathname}\n` +
    `   ${Object.keys(lookup as Lookup).length} MacroVectors, ` +
    `${Object.keys(composed as Maxima).length} maximum groups, ` +
    `${Object.keys(severity as Depths).length} depth groups`,
);
