# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

The first release that decides something about what it finds. Before this, the scanner reported every
advisory it got back from OSV and let Bun act on all of them; it now assesses how serious each
advisory is, blocks only on the level you chose, and stops re-asking OSV about records it already
has. It also became fail-closed: an outage or a bad config used to look like a clean project.

### Added

- **Severity assessment.** Each advisory is resolved to a severity from the sources OSV publishes,
  in the order their authority runs: `MAL-*` is always critical, then the database's own
  `database_specific.severity` label, then the CVSS vector of the `affected` entry naming the
  queried package, then the record's top-level `severity[]`. Nothing published a severity — the
  advisory is reported as `unknown` rather than as an unthreatening hit.
- **CVSS v3.1 and v4.0 scoring.** Vectors are parsed into a base score and a rating locally, so the
  databases that publish only a vector still get a verdict. The v4.0 tables are generated from
  FIRST's reference calculator rather than transcribed
  ([#6](https://github.com/zhelvis/bun-security-scanner/issues/6),
  [#12](https://github.com/zhelvis/bun-security-scanner/issues/12)).
- **`block` and `onUnknown` in `bun-security-scanner.json`.** `block` picks the lowest severity that
  stops the installation (`high` by default); `onUnknown` decides what an unassessed advisory does
  (`warn` by default). A value that is not one of the accepted ones is a `ConfigError` naming the
  file and the key, and blocks the installation rather than falling back to a default
  ([#5](https://github.com/zhelvis/bun-security-scanner/issues/5)).
- **Record cache.** `GET /v1/vulns/{id}` answers are kept between installs under `id` plus the
  `modified` stamp the batch answer carried, which is OSV's own statement of whether a record can
  have changed — so there is no TTL and no guessing. A repeat install of the same tree asks for none
  of them. `BSS_CACHE=off` switches it off, `BSS_CACHE_DIR` moves it, `BSS_DEBUG=1` prints what a
  scan did ([#11](https://github.com/zhelvis/bun-security-scanner/issues/11)).
- **Advisory descriptions carry the verdict and its source**, e.g.
  `[high, CVSS v3.1 7.5 AV:N/…]` or `[critical, MAL-*]`, so a warning can be judged without opening
  the OSV record.
- **CI** running generation, formatting, lint (type-aware), tests and the build
  ([#9](https://github.com/zhelvis/bun-security-scanner/issues/9)), and a test suite that grew from
  125 to 285 tests, all of them offline.
- README sections for severity, the record cache and failure handling.

### Changed

- **An unknown severity warns instead of blocking.** It is the absence of a verdict, not a low one,
  and a scanner that blocked on it would be unusable on ecosystems the databases have not finished
  triaging; one that ignored it would quietly drop the least-triaged — usually newest and least
  reviewed — packages out of the block list.
- **Advisories are attributed to the package that was queried**, not to `affected[0]`. One record can
  name many packages; it is now reported per queried package, and the duplicates that produced are
  collapsed by `name` + `version` + `id`.
- **`OsvClient.queryBatch` returns `{ id, modified }` per hit instead of an id string.** The stamp is
  what a cached record is compared against, so it cannot be dropped at the batch boundary
  ([#11](https://github.com/zhelvis/bun-security-scanner/issues/11)).
- Configuration is validated through a schema and reported as `ConfigError`, with the file's own parse
  error kept as `cause`, instead of surfacing as a validation dump.

### Fixed

- **Advisories past the first page of a batch answer were never reported.** `querybatch` returns
  `next_page_token` per query; only the queries that carry one are re-sent, each with its own
  `page_token`, and the package-to-vulnerabilities mapping is preserved
  ([#1](https://github.com/zhelvis/bun-security-scanner/issues/1)).
- **Fail open → fail closed.** An unreachable OSV, an HTTP error, a payload that cannot be read, a
  broken pagination loop, and an invalid or malformed config all throw and abort the installation.
  A scan that could not be completed no longer looks like a clean project
  ([#1](https://github.com/zhelvis/bun-security-scanner/issues/1)).
- **The record cache never hit.** OSV's batch answer rounds `modified` to microseconds while the
  record itself carries nanoseconds for the same publish, so the two strings never matched and every
  scan re-fetched everything. Stamps are compared as instants now.
- A record that two pages of one query disagree about is treated as having no stamp at all — fetched
  rather than cached under a freshness neither page stated.
- `BSS_DEBUG=1` printed nothing for a scan that fetched nothing. A tree whose packages are all
  excluded is the suspiciously fast install the line exists to explain, and it was the one case that
  answered nothing.

## [0.0.2] - 2026-10-06

### Added

- `bun-security-scanner.json` with `excludes`: `{ "name", "version" }` entries are left out of the
  scan entirely ([#3](https://github.com/zhelvis/bun-security-scanner/issues/3)).

## [0.0.1] - 2026-03-09

### Added

- Initial scanner for [Bun's security scanner API](https://bun.sh/docs/pm/security-scanner-api):
  packages are queried against the [OSV API](https://google.github.io/osv.dev/api/) in batches and
  returned as `Bun.Security.Advisory[]`.

[0.1.0]: https://github.com/zhelvis/bun-security-scanner/compare/v0.0.2...v0.1.0
[0.0.2]: https://github.com/zhelvis/bun-security-scanner/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/zhelvis/bun-security-scanner/releases/tag/v0.0.1
