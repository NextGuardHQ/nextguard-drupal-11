# Changelog

All notable changes to the NextGuard Drupal module are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/) and the
project adheres to [Semantic Versioning](https://semver.org/).

## [1.3.0]

### Added
- Internal security audit sent with each inventory sync: pending security updates
  for core and contrib (SA-CORE / SA-CONTRIB), risky permissions for anonymous /
  authenticated roles, configuration hardening (PHP errors shown to visitors,
  update notifications), unused admin accounts and writable `settings.php`.
- Exact contrib module versions — invisible to any external scan — are what make
  SA-CONTRIB advisories actionable.

### Security
- Findings never carry usernames, emails, hashes or file contents; flagged
  accounts are reported by uid with a masked name.

### Notes
- Additive and fail-safe: every check is isolated and time-boxed; if the audit
  fails or times out, the module inventory still syncs (marked partial).

## [1.0.0]

### Added
- Initial release: syncs enabled modules and themes to NextGuard via
  `hook_cron()` for continuous CVE monitoring.
- `drush nextguard:sync` command for on-demand syncing.
