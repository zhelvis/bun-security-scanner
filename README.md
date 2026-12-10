# bun-security-scanner

Scanner for Bun's package installation process. Protects your projects from supply chain attacks.

## Features

- Real-time security scanning during package installation using [OSV API](https://google.github.io/osv.dev/api/)
- Native integration with [Bun's security scanner API](https://bun.sh/docs/pm/security-scanner-api)
- Optimized batch requests for fast scans, with pagination so no advisory is dropped
- Fails closed: an unreachable or broken OSV answer blocks the installation instead of reporting a clean project
- Blocks on severity, not on every hit: `high` and `critical` stop the install, anything lesser warns
- Remembers OSV records between installs, keyed by their own `modified` stamp, so a repeat install asks for none of them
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

The scanner needs a Bun build with the
[security scanner API](https://bun.sh/docs/pm/security-scanner-api): if `bunfig.toml` rejects
`[install.security]`, that Bun is too old to load a scanner. `valibot` is a peer dependency and is
installed along with the scanner.

Bun hands the scanner every package it is about to install, with one exception worth knowing:
`bun add <pkg>` in a project that already has a lockfile and `node_modules` sends only the packages
that command touches, so `bun install` is the command that scans the whole tree.

## Configuration

Create `bun-security-scanner.json` in your project root:

```json
{
  "excludes": [
    {
      "name": "package-name",
      "version": "1.0.0"
    }
  ],
  "block": "high",
  "onUnknown": "warn"
}
```

| Field       | Values                              | Default | Meaning                                        |
| ----------- | ----------------------------------- | ------- | ---------------------------------------------- |
| `excludes`  | list of `{ "name", "version" }`     | `[]`    | package versions left out of the scan entirely |
| `block`     | `low`, `medium`, `high`, `critical` | `high`  | lowest severity that stops the installation    |
| `onUnknown` | `warn`, `fatal`                     | `warn`  | what to do when no source published a severity |

Both severity fields are optional and default as above; `excludes` keeps its shape. A version is
excluded only when name **and** version match, so an exemption cannot outlive the release it was
written for.

An invalid value blocks the installation instead of being ignored: `block: "urgent"` throws
`ConfigError` naming the file and the key, because a scanner that quietly fell back to its defaults
would install what the user had just asked it to stop.

```
./bun-security-scanner.json is not usable: "block" must be low, medium, high or critical
```

By default, config is loaded from `./bun-security-scanner.json`. You can specify a custom path via the `BSS_CONFIG_PATH` environment variable:

```sh
BSS_CONFIG_PATH=./path/to/config.json bun install
```

If no config file exists, the scanner runs with the defaults above and no exclusions.

## Severity

An OSV hit is not by itself a reason to stop an installation: most records are triaged, and the
scanner reads that triage rather than treating every hit as fatal. Sources are consulted in this
order, and the first one that answers decides:

| Source                                                        | Reads                                   |
| ------------------------------------------------------------- | --------------------------------------- |
| `MAL-*` record id                                             | critical, whatever else the record says |
| `database_specific.severity`                                  | the label the database published        |
| `affected[].severity` of the entry naming the package scanned | its CVSS vector                         |
| top-level `severity[]`                                        | its CVSS vector                         |
| nothing                                                       | `unknown`                               |

Labels are read case-insensitively, and GitHub's scale is normalised to the CVSS one: `MODERATE`
becomes `medium`, `NONE` becomes `low`. An unrecognised label is treated as no answer and lets the
next source speak, so a database inventing a word cannot turn into a silent `unknown`.

Where a vector decides the severity, `CVSS_V4` wins over `CVSS_V3`, which wins over `CVSS_V2`,
even when the older vector scores higher — the newest formula is the better estimate, and picking by
score would make the result depend on which database happened to fill a field in. A vector that
cannot be parsed is no answer, and the next version or source is asked.

The severity then maps onto the level Bun prints. At the default `block` of `high`:

| Severity           | Level                                        |
| ------------------ | -------------------------------------------- |
| `critical`, `high` | `fatal`                                      |
| `medium`, `low`    | `warn`                                       |
| `unknown`          | `warn`, or `fatal` with `onUnknown: "fatal"` |

`unknown` is off the scale rather than at its bottom, so `block` has nothing to compare it against
and `onUnknown` answers for it. It warns by default: a record OSV has not finished triaging is not
evidence of danger, and blocking on it would stop installs over data nobody has read yet — a
different failure from the one failure handling closes. Bun turns warnings into hard failures in CI,
so nothing is quietly ignored either.

Every advisory names its verdict and where it came from, so a warning can be judged without opening
the record:

```
Prototype pollution in example-package [high, database_specific HIGH]
Prototype pollution in example-package [critical, severity[] CVSS_V4 9.3]
Malicious code in example-package [critical, MAL-* record]
Prototype pollution in example-package [unknown, no published severity]
```

`excludes` remains the way to accept a finding you have reviewed; `block` decides how much of the
scale stops the installation.

## Record cache

`GET /v1/vulns/{id}` is the expensive part of a scan: around 200 ms per advisory, and every install
paid for it again. OSV's batch answer already carries `modified` for each record, which is OSV's own
statement of whether the record can have changed, so a record already stored under that stamp cannot
return anything newer and the request is skipped. There is no TTL and no guessing: the stamp is the
freshness rule.

| Setting               | Value                                                         |
| --------------------- | ------------------------------------------------------------- |
| Location              | `${XDG_CACHE_HOME:-~/.cache}/bun-security-scanner/records-v1` |
| Override the location | `BSS_CACHE_DIR`                                               |
| Switch off            | `BSS_CACHE=off` (also `0`, `false`, `no`)                     |
| Entries kept          | 10 000, then the least recently written go                    |
| What is on disk       | the record exactly as OSV returned it, and its stamp          |

A cache is an optimization, not a security control, so it is the one part of the scanner that never
blocks an installation: an unwritable, unreadable or corrupt cache becomes a miss and the record is
fetched. What it also never does is serve something it cannot vouch for:

- no `modified` in the batch answer means freshness is unknown, so the record is fetched and not stored;
- a different `modified` means the record changed, so the entry is not used;
- a record the API no longer serves is dropped from the cache rather than outliving it on disk;
- an entry that does not parse, or does not name itself, is a miss.

Nothing that is not OSV record data is written: no paths, no package lists, no tokens. Ids come from
the network, so each filename is sanitised and salted with a fingerprint of the id — an id like
`../../.ssh/authorized_keys` stays inside the cache directory and cannot collide with another id.

`BSS_DEBUG=1` prints one line about the scan, which is how a scan that was suspiciously fast, or
suspiciously slow, gets explained:

```
[bun-security-scanner] 612 records, 588 served from the cache
```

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
(`POST /v1/querybatch` or `GET /v1/vulns/{id}`). A config the scanner cannot use is reported as a
`ConfigError`, whose message names the file and the key that is wrong, with the file's own parse
error kept as `cause`.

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
the pool is sized at 24 rather than as high as possible, and why the [record cache](#record-cache)
exists — a repeat install of the same tree asks for none of them.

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

## Changelog

[CHANGELOG.md](CHANGELOG.md) records what each release changed, and why it needed changing.

## License

MIT — see [LICENCE.md](LICENCE.md).
