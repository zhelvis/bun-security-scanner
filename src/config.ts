import path from "node:path";
import * as v from "valibot";
import { DEFAULT_POLICY, type SeverityPolicy } from "./severity";

/** Where the scanner looks unless `BSS_CONFIG_PATH` says otherwise. */
export const DEFAULT_CONFIG_PATH = "./bun-security-scanner.json";

/** A package the user has accepted as it is: excluded from the scan entirely. */
export interface Exclusion {
  readonly name: string;
  readonly version: string;
}

/**
 * Everything the scanner can be told to do differently. The two severity fields are the policy
 * {@link advisoryLevel} reads, so a config that parses is a policy that applies.
 */
export interface Config extends SeverityPolicy {
  readonly excludes: readonly Exclusion[];
}

/** The config file cannot be read or does not say what it should. */
export class ConfigError extends Error {
  readonly configPath: string;

  constructor(configPath: string, reason: string, options?: { cause?: unknown }) {
    // Reads as a sentence, since this is what Bun prints when the scan throws:
    // `./bun-security-scanner.json is not usable: "block" must be low, medium, high or critical`.
    super(`${configPath} ${reason}`, options);
    this.name = "ConfigError";
    this.configPath = configPath;
  }
}

const exclusionSchema = v.object({
  name: v.string("must be a string"),
  version: v.string("must be a string"),
});

const configSchema = v.object({
  excludes: v.optional(v.array(exclusionSchema, "must be a list of { name, version } objects"), []),
  // `unknown` is deliberately absent: it is not a level of severity, it is the absence of one,
  // and `onUnknown` is where the user says what to do about that.
  block: v.optional(
    v.picklist(["low", "medium", "high", "critical"], "must be low, medium, high or critical"),
    DEFAULT_POLICY.block,
  ),
  onUnknown: v.optional(
    v.picklist(["warn", "fatal"], "must be warn or fatal"),
    DEFAULT_POLICY.onUnknown,
  ),
});

/**
 * Reads and validates the config, defaulting what it does not say.
 *
 * Fails closed on every unusable answer: a config that cannot be read means the scanner does not
 * know what the user wanted excluded or how strict to be, and guessing in a security tool means
 * installing a package the user would have blocked. The scan throws rather than carrying on with
 * defaults.
 *
 * @param source path to the config; defaults to `BSS_CONFIG_PATH`, then `bun-security-scanner.json`
 */
export async function getConfig(
  source = process.env.BSS_CONFIG_PATH ?? DEFAULT_CONFIG_PATH,
): Promise<Config> {
  const configPath = resolve(source);
  const file = Bun.file(configPath);

  if (!(await file.exists())) {
    return v.getDefaults(configSchema);
  }

  let contents: unknown;

  try {
    contents = await file.json();
  } catch (error) {
    // Not JSON at all: the reason is worth quoting, since the usual cause is a trailing comma left
    // by an editor and the user should not have to hunt for it.
    throw new ConfigError(configPath, `is not valid JSON: ${reason(error)}`, { cause: error });
  }

  // Every field is optional, so an array or a bare word would satisfy the schema below while
  // saying nothing — and a scanner that silently reads defaults from a file the user believes they
  // configured is the failure mode this whole function exists to avoid.
  if (typeof contents !== "object" || contents === null || Array.isArray(contents)) {
    throw new ConfigError(configPath, 'must be an object with "excludes", "block" and "onUnknown"');
  }

  const parsed = v.safeParse(configSchema, contents);

  if (!parsed.success) {
    throw new ConfigError(configPath, `is not usable: ${issues(parsed.issues)}`);
  }

  return parsed.output;
}

function resolve(source: string): string {
  return path.resolve(process.cwd(), source);
}

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * One line per problem, naming the key it is in: `"block" must be low, medium, high or critical`.
 * Valibot's own messages say what was expected; what they do not say is which file, which is the
 * first thing a user reading a stack trace wants to know.
 */
function issues(caught: readonly v.BaseIssue<unknown>[]): string {
  const described = caught.map((issue) => {
    // Valibot reports a missing key as "Invalid key: Expected ... but received undefined", which
    // says the same thing twice once the key is named; what a user needs is that it is missing.
    const detail =
      issue.received === "undefined" ? "is required" : (issue.message ?? "has an unexpected value");
    const key = pathOf(issue.path);

    return key ? `"${key}" ${detail}` : detail;
  });

  return described.length > 0 ? described.join("; ") : "no field could be read";
}

/** `excludes[0].name`, the way the user would write it in the file. */
function pathOf(trail: v.BaseIssue<unknown>["path"]): string | null {
  if (!trail?.length) {
    return null;
  }

  let joined = "";

  for (const entry of trail) {
    const key = String(entry.key);

    joined += /^\d+$/.test(key) ? `[${key}]` : joined ? `.${key}` : key;
  }

  return joined;
}
