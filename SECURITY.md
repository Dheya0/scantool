# Security Policy | سياسة الأمن

## Supported versions

`main` is the only long-lived, supported, and maintained release branch. Work should use short-lived topic branches only when a pull request is needed; merge them into `main` after required CI checks pass, then remove the topic branch. Do not create or maintain parallel `release/*`, `integration`, or permanent feature branches. Historical branches are archival snapshots, not supported release lines.

## Reporting a vulnerability

- Report privately through GitHub Security Advisories for this repository.
- Do not publish exploit details in public issues before coordinated disclosure.
- Include the affected commit, impact, reproduction conditions, and whether the finding affects a deployed instance.
- The maintainer will acknowledge a report within 72 hours where reasonably possible and coordinate remediation and disclosure.

## Safe operation

- Use the scanner only against systems you own or are explicitly authorized to assess.
- Keep `SCANNER_ALLOW_INTERNAL_TARGETS=0` outside isolated lab environments.
- Do not expose Redis, PostgreSQL, worker ports, or the browser proxy to untrusted networks.
- Set unique production secrets, enforce HTTPS, and rotate API keys if exposure is suspected.
- Keep dependencies and the runtime image patched.
- Scan credentials and tokens must not be committed to Git or included in issue reports.

## Production deployment

- Never commit `.env`, database volumes, scan artifacts, or secrets.
- Use a dedicated least-privilege database and queue account.
- Restrict access to scan reports and site maps to their owning tenant.
- Review scope, permissions, and active-test consent before each engagement.
- Back up PostgreSQL and verify restore procedures before upgrades.

## Scope of active testing

The default assessment path is non-destructive. Tests that can change application state, perform transactions, submit workflows, or access sensitive records must remain blocked unless a narrowly scoped, independently reviewed workflow explicitly permits the test. General authorization to scan a site is not consent to perform destructive actions.
