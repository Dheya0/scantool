# Critical-route active testing

The site map classifies sensitive endpoints for review. A route label is a prioritization signal, not proof of a vulnerability.

## Consent workflow

1. Select a critical/high route in the site map.
2. Review the route classification and the exact URL to be tested.
3. Confirm site ownership or current written permission from the owner.
4. Acknowledge that active requests can appear in site logs, create load, or cause unexpected behavior.
5. Enter the confirmation phrase and submit.

The consent record is attached to the completed discovery scan. It contains the account that accepted, timestamp, source scan, route asset key and sanitized locator, test profile, exact path scope, child scan ID, and acknowledgement version. Query values and credential values are not written to that audit record.

## Active-test limits

- A separate child scan is created; the discovery scan and its site graph remain unchanged.
- Only the selected inventoried route, host, and port are accepted.
- The scanner's central network policy blocks requests to any other path. Async crawling and browser automation are disabled for this restricted workflow.
- The selected profile uses the crawler, application-surface mapper, SQL injection, XSS, adaptive behavior, security-header, and information-disclosure modules.
- The central adaptive safe-request policy stays enabled. It rejects destructive HTTP methods, mutation/action routes, delay/execution/file-disclosure payload patterns, and POST requests without read-only semantics.
- Route markers for delete, transfer, purchase, checkout, logout, reset, upload, confirm, and other state-changing operations remain visible in the inventory but are not eligible for automatic active testing.
- Network operations and wall-clock time have hard per-test limits.

The acknowledgement is an audit record of the scanning account's attestation. It does not independently verify the site owner's permission, waive any party's legal duties, or automatically transfer liability.
