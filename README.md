# bun-security-scanner

Scanner for Bun's package installation process. Protects your projects from supply chain attacks.

## Features

- Real-time security scanning during package installation using [OSV API](https://google.github.io/osv.dev/api/)
- Native integration with [Bun's security scanner API](https://bun.sh/docs/pm/security-scanner-api)
- Optimized batch requests for fast scans, with pagination so no advisory is dropped
- Fails closed: an unreachable or broken OSV answer blocks the installation instead of reporting a clean project
- Configurable package exclusions

## Usage

1. Install scanner

```sh
bun add -D @zhelvis/bun-security-scanner
```

2. Add to your `bunfig.toml`

```toml
[install.security]
scanner = "@zhelvis/bun-security-scanner"
```

## Configuration

Create `bun-security-scanner.json` in your project root to exclude packages from scanning:

```json
{
  "excludes": [
    {
      "name": "package-name",
      "version": "1.0.0"
    }
  ]
}
```

By default, config is loaded from `./bun-security-scanner.json`. You can specify a custom path via the `BSS_CONFIG_PATH` environment variable:

```sh
BSS_CONFIG_PATH=./path/to/config.json bun install
```

If no config file exists, the scanner runs without exclusions.

## Failure handling

Scanning fails closed. When OSV is unreachable, answers with an error, or answers with a payload
that cannot be read, and when the config file is invalid or malformed, `scan()` throws and Bun
cancels the installation. A scan that cannot be trusted never looks like a clean project.

Three answers are tolerated, because they carry information rather than an outage:

- a record that returns `404` to `GET /v1/vulns/{id}` went stale between the batch call and the
  lookup, so it is skipped;
- a `withdrawn` record was retracted by its source, so it is not reported;
- packages listed in `excludes`, and repeated `name@version` entries, are never queried at all.

Every OSV error is reported as an `OsvError`, whose `context` names the failing call
(`POST /v1/querybatch` or `GET /v1/vulns/{id}`).

Transient failures are retried before the installation is blocked. The limits below are the
defaults; `createScanner()` accepts overrides under `osv`.

| Setting                                    | Default                          |
| ------------------------------------------ | -------------------------------- |
| Queries per `POST /v1/querybatch` request  | 1000                             |
| Pages followed per query                   | 32                               |
| Parallel `POST /v1/querybatch` requests    | 4                                |
| Parallel `GET /v1/vulns/{id}` requests     | 24                               |
| Timeout per request                        | 10 s                             |
| Retries on HTTP 429/5xx and network errors | 2, backoff from 250 ms, doubling |

`GET /v1/vulns/{id}` is the expensive call: a record request costs around 200 ms and
`api.osv.dev` answers roughly 60–70 of them per second before each one slows down, which is why
the pool is sized at 24 rather than as high as possible.

A `next_page_token` that repeats itself, or a query that keeps returning one, aborts the scan
instead of looping forever.

## Development

1. Install dependencies

```sh
bun install
```

2. Generate the OSV API client into `src/client` (gitignored, must exist before lint/test/build)

```sh
bun run generate
```

3. Run checks — the same set CI runs

```sh
bun run fmt:check
bun run lint
bun run test
```

`bun run lint` is type-aware (oxlint with tsgolint), so it also reports type errors.

4. Build ESM module

```sh
bun run build
```

Tests replace `fetch` with a mock, so they run without network access. OSV payloads used by
tests live in `test/fixtures`.

Format sources with:

```sh
bun run fmt
```

### CVSS v4.0 data tables

`src/cvss-v4-tables.ts` holds the MacroVector scores and the equivalence-group boundaries the v4
scorer reads. They are derived data, not hand-written numbers, and the extraction is committed so
the file can be reproduced rather than trusted:

```sh
bun run generate:cvss
```

The tables come from FIRST's reference calculator under BSD-2-Clause, and `LICENCE.md` carries the
attribution. The expected scores in `test/fixtures/cvss-golden.json` come from an independent
implementation of the specification rather than from this scorer, so the two agreeing says
something: in particular, a score that lands exactly on a tenth is rounded up, where FIRST's own
calculator rounds it down.
