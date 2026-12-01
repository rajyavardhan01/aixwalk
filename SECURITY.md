# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories: open the
[Security tab](https://github.com/rajyavardhan01/aixwalk/security) of this repository and
choose **Report a vulnerability** (direct link:
<https://github.com/rajyavardhan01/aixwalk/security/advisories/new>). Do not open a public
issue for security problems.

Include the aixwalk version, a description of the issue and steps to reproduce it. You can
expect an acknowledgement within 7 days. Fixes are released as patch versions and credited in
the changelog unless you prefer otherwise.

## Scope

aixwalk is a dataset plus a small read-only CLI. In scope: crashes or unexpected file writes
from the CLI, and mappings that are wrong in a way that could mislead a security assessment
(for example, a category mapped to the wrong ATLAS technique). Ordinary mapping corrections
are welcome as regular issues or pull requests.

## Supported versions

Only the latest release receives security fixes during the 0.x series.
