# AGENTS.md — how to work in the bun-security-scanner repository

A security scanner for `bun install`: it checks packages through the OSV API and returns
`Bun.Security.Advisory[]`. Published on npm as `@zhelvis/bun-security-scanner`. The entry point is
`src/index.ts`; the OSV client is generated into `src/client`.

## Commands

```bash
bun install
bun run generate     # generates src/client; required before lint/test/build
bun run fmt:check
bun run lint         # type-aware (oxlint + tsgolint): also reports type errors
bun run test
bun run build        # rolldown -> dist/
```

- Bun only. `npm`/`npx` in commands or documentation is a mistake.
- No separate `tsc --noEmit`: `bun run lint` already checks types through `typeAware`/`typeCheck`.
  `typescript` stays in devDependencies for `@hey-api/openapi-ts`, which needs the compiler JS API
  that the native TS 7 package does not expose.
- Before a PR, run the same set CI runs (`.github/workflows/ci.yml`).
- `src/client` is generated and gitignored: never edit it by hand, never commit it. CI generates it
  before lint/test/build.
- Tests never reach the network: OSV is mocked through `createScanner({ fetch })`, and recorded
  payloads live in `test/fixtures`.
- `dist/` is not committed.

## Architecture

- `src/index.ts` — exports `scanner` and orchestrates the scan.
- `src/config.ts` — valibot schema, defaults and `ConfigError` for `bun-security-scanner.json`.
- `src/osv.ts` — the only place that knows about OSV: batch queries, pagination, retries, cache.
- `src/cache.ts` — filesystem cache of OSV records, keyed by `id` + `modified`; never blocks a scan.
- `src/severity.ts` — resolves an OSV record to a `Severity` and maps it to a Bun advisory level.
- `src/cvss.ts` — scores a CVSS v3/v4 vector; `src/cvss-v4-tables.ts` is the data it reads,
  generated from FIRST's reference calculator with `bun run generate:cvss` and never edited by hand.
- `openapi-ts.config.ts` — generates the client from the OSV OpenAPI spec
  (`https://osv.dev/docs/osv_service_v1.swagger.json`).
- `rolldown.config.ts` — ESM build; `valibot` and `node:path` are external.
- Scanner config: `bun-security-scanner.json`; the path is overridden with `BSS_CONFIG_PATH`.
  Environment: `BSS_CACHE=off` disables the record cache, `BSS_CACHE_DIR` moves it, `BSS_DEBUG=1`
  prints one line about what the scan did.
- `valibot` validates the config and API responses and is a runtime peer dependency; `typescript` is
  a devDependency used by the generator only.

## Invariants

These are requirements for the scanner, not all of them implemented yet; open issues track the rest.

- **Fail-closed.** OSV API, network, pagination, and invalid-config errors must block installation
  instead of returning an empty list.
- **OSV pagination.** `querybatch` can return `next_page_token` for individual queries. Only those
  queries are re-sent, each with its own `page_token`, and the package-to-vulnerabilities mapping is
  preserved.
- **Advisory attribution.** The package of an advisory comes from the request, not from
  `affected[0]`.
- **Cache.** `GET /v1/vulns/{id}` answers are cached by `id` plus the `modified` the batch reported.
  An unknown or differing stamp means fetch, a record the API no longer serves is evicted, and a cache
  that cannot be read or written degrades to a miss: it never blocks an installation and never hides an
  OSV error.
- **Severity.** The default blocking threshold is `high`; unknown severity degrades to `warn`;
  `MAL-*` is always `critical`; CVSS v3 and v4 vectors must be supported.
- **Config.** `excludes` keeps its current shape; new fields (`block`, `onUnknown`) are validated and
  documented in the README.
- **Secrets.** API keys live in `.secrets/` (gitignored) or the environment; config files reference
  them through `{file:...}` / `{env:...}`.

## Git and PRs

- Branch `type/name`, Conventional Commits.
- Reference the issue in the PR (`Closes #N`).
- Everything committed is written in English: issue titles and bodies, PR descriptions, commit
  messages, code comments, `README.md`, `AGENTS.md`.
- CI must stay green: it checks generation, formatting, lint (which also checks types), tests, and
  the build.
- Do not commit `src/client`, `dist`, `.secrets`, `*.tgz`.

## Release

- Write `CHANGELOG.md` first (Keep a Changelog): entries say what stopped being wrong, not which PR
  closed, and its compare links resolve only once the tag exists.
- `bun run preflight` runs the set CI runs; `prepublishOnly` runs it again, because `files` is `dist/`
  and publishing without a build ships whatever the directory happens to hold.
- Publish with `bun publish`. `package.json` carries `publishConfig.access: "public"`: without it a
  scoped package publishes private and nobody can `bun add` it.
- Tag the release `vX.Y.Z`. `v0.0.1` and `v0.0.2` point at the trees npm actually served, which is not
  always the merge commit on `main`.
- Verify a release as a user receives it: pack with `bun pm pack`, install the tarball into a scratch
  project, and check that a vulnerable package aborts `bun install`. The scanner must be a dependency
  before `bunfig.toml` names it, or Bun refuses the install. Tests mock `fetch`, so only this says Bun
  accepted the module.

## Documentation

- `README.md` is the source of truth for usage and configuration.
- The current work plan lives in open GitHub issues.
- Do not duplicate the same fact across several documents.

## OpenCode

- `opencode.jsonc` wires the Sense AI provider; the key is read from `.secrets/llm-key` through
  `{file:...}`.
- `.secrets/` is gitignored: the key is never committed and never pasted into texts.
