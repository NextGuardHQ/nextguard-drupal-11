# Changelog

All notable changes to the NextGuard Drupal module are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/) and the
project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0]

### Added
- Initial release: syncs enabled modules and themes to NextGuard via
  `hook_cron()` for continuous CVE monitoring.
- `drush nextguard:sync` command for on-demand syncing.
