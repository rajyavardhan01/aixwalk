# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.4] - 2026-12-02

### Fixed

- Correct ORCID iD in the citation and Zenodo metadata.

## [0.1.3] - 2026-12-01

### Added

- Zenodo metadata (`.zenodo.json`): each release is archived with a DOI linked to the source article(s).

## [0.1.2] - 2026-12-01

### Changed

- CI installs its tools from hash-pinned requirement files; GitHub Actions are pinned by commit; CodeQL scanning added.

## [0.1.1] - 2026-12-01

### Changed

- README uses absolute links, so the demo, badges and links also work on PyPI.
- Release workflow: re-running a release updates it instead of failing.
- OpenSSF Scorecard workflow uses `scorecard-action` v2.6.0.

## [0.1.0] - 2026-11-30

### Added
- 24 AI security categories (`AIX-01` to `AIX-24`) mapped to OWASP Top 10 for LLM
  Applications 2025, OWASP Top 10 for Agentic Applications 2026, MITRE ATLAS (v2026.11),
  NIST AI RMF 1.0 and ISO/IEC 42001 Annex A control groups, plus CWE where meaningful.
- Bundled reference data for every framework so each mapped identifier is validated.
- `aixwalk` CLI: `list`, `show`, `lookup` (reverse lookup), `frameworks`, `export` (md/csv/json).
- Python API: `aixwalk.categories()`, `aixwalk.get()`, `aixwalk.lookup()`, `aixwalk.framework()`.
- Generated `CROSSWALK.md` and `crosswalk.csv`.

[Unreleased]: https://github.com/rajyavardhan01/aixwalk/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/rajyavardhan01/aixwalk/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/rajyavardhan01/aixwalk/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/rajyavardhan01/aixwalk/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/rajyavardhan01/aixwalk/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rajyavardhan01/aixwalk/releases/tag/v0.1.0
