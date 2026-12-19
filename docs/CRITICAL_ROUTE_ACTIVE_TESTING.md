# Critical-route active testing

The site map classifies sensitive endpoints for review. A route label is a prioritization signal, not proof of a vulnerability.

## Consent workflow

1. At scan start, select the separate automatic sensitive-route testing consent when you own the target or have current written permission.
2. Run the discovery scan normally. The parent scan is not held open for per-route approval.
3. After discovery, the worker builds a bounded plan from the current scan's persisted application graph and queues one isolated child job per eligible route.
4. The report records the authorization, exact route scope, each route's test status, reasons for exclusions, and links to child reports.

The consent record is attached to the discovery scan. It contains the account that accepted, timestamp, source scan, route asset key and sanitized locator, test profile, exact path scope, child scan ID, and acknowledgement version. Query values and credential values are not written to that audit record.

## Active-test limits

- A separate child scan is created; the discovery scan and its site graph remain unchanged.
- Only the selected inventoried route, host, and port are accepted.
- The scanner's central network policy blocks requests to any other path. Async crawling and browser automation are disabled for this restricted workflow.
- The selected profile uses the crawler, application-surface mapper, SQL injection, XSS, adaptive behavior, security-header, and information-disclosure modules.
- GET, HEAD, and OPTIONS remain available under the normal safe-assessment rules.
- POST is not globally disabled. A POST operation is eligible only when the current graph contains explicit read-only evidence from an API operation or observed form, such as read_only=true or an operation type of query/read. The batch child enables the explicit read-only POST requirement, so the central request gate re-checks read-only evidence for every POST request.
- API operations and forms without explicit read-only semantics are not sent automatically. They appear in the report with a reason; this is not treated as a successful test.
- State-changing methods, action routes, mutation-bearing fields, method-override headers, sensitive parameters, and non-synthetic values remain blocked by the existing central policy.
- Network operations and wall-clock time have hard per-route limits.

The acknowledgement is an audit record of the scanning account's attestation. It does not independently verify the site owner's permission, waive any party's legal duties, or automatically transfer liability.
