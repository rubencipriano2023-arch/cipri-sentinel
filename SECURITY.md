# Security Policy — CIPRI SENTINEL

CIPRI SENTINEL is an independent research prototype and is not production-hardened.

## Supported release

The current development line is v1.1.0. Security fixes are considered for the current main branch.

## Reporting a vulnerability

Please do not publish exploitable details, credentials, personal information, internal asset identifiers or non-public vulnerability data in a public issue. Use GitHub's private vulnerability reporting feature if enabled for this repository. Otherwise, contact the repository owner privately through the contact details on the GitHub profile.

Include the affected version/commit, a concise impact description, reproducible steps using a local test environment, sanitized logs and a suggested mitigation if known.

Do not test the platform against systems you do not own or have explicit permission to assess.

## Current limitations

Before network exposure, review authentication, rate limiting, role-based access, database migrations, secret management, browser token storage, audit integrity, backups, dependency vulnerabilities and deployment configuration. See documentation/SECURITY.md and documentation/THREAT_MODEL.md.

This policy is not a security certification or penetration-test report.
