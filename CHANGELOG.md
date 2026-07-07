# Changelog

All notable changes to **MORTIS** are documented here.  
Author: **hassanazeem2** ([Hassan Azeem](https://hazeem.org))

---

## [1.2.0] — 2026-07-07

### Added
- Case history viewer in the main menu (option 8)
- `--changelog` CLI flag to print release notes
- Author and version metadata saved in every case file
- `CHANGELOG.md` with full project history
- Consistent `hassanazeem2` attribution across all modules

### Changed
- Repository URL updated to [github.com/hassanazeem2/mortis](https://github.com/hassanazeem2/mortis)
- Banner and setup wizard now show version and author
- Export reports include tool version and author fields
- README updated with changelog section and v1.2.0 quick reference

### Fixed
- GitHub remote aligned with renamed repository (`mortis` not `mortis1`)
- Case store writes version metadata on every save

---

## [1.1.0] — 2026-06-19

### Added
- `--demo` mode — full simulated investigation without credentials
- Case file persistence at `~/.mortis/cases/`
- Key health check via IAM `GetAccessKeyLastUsed`
- HTML and SARIF export formats
- Pre-commit hook to block AWS keys (`./scripts/install-hook.sh`)
- `--version` flag
- MIT LICENSE
- GitHub Actions workflow (runs `--demo` on push)

### Fixed
- Export menu now reads saved findings instead of empty reports
- Full forensic report now includes S3 bucket scan
- First run offers demo or setup when no config exists
- README clone URL corrected

### Changed
- Menu reorganized into Exhumation / Autopsy / Burial / Demo phases
- Credential autopsy report, blast radius map, exposure clock, risk scoring
- Remediation playbook with copy-paste commands

---

## [1.0.0] — 2026-06-19

### Added
- Initial release of MORTIS credential forensics CLI
- GitHub repository scanner (8 secret types)
- S3 bucket scanner with public access detection
- CloudTrail analyzer and forensic key tracer
- JSON and Markdown report export
- Interactive Rich terminal UI
- Setup wizard for AWS + GitHub credentials

---

[1.2.0]: https://github.com/hassanazeem2/mortis/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/hassanazeem2/mortis/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/hassanazeem2/mortis/releases/tag/v1.0.0
