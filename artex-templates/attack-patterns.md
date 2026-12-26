# Universal Attack Patterns
## Proven patterns from live engagements — adapt per target

---

## Pattern 1: Cross-Route Auth Inconsistency
**Works on:** Any app with route-based auth (Spring Security, Express middleware, Django middleware, Laravel middleware)

**Concept:** Auth enforcement is per-route, not global. Some routes miss the auth middleware.

**Method:**
1. Map all routes with their auth status (401=protected, non-401=unprotected)
2. For each protected route, test variants:
   - Different HTTP methods (GET protected, POST not?)
   - Different URL casing (/API/Users vs /api/users)
   - Trailing slash (/api/users/ vs /api/users)
   - Path parameter tricks (/api/users/./profile)
   - Version variants (/v1/ vs /v2/ vs no version)
3. Cross-service testing: same path under different service prefixes/namespaces

**Prompt template:**
```
Test every discovered endpoint with NO authentication token. Record which return
401/403 (auth enforced) vs any other response (auth gap). For each auth-enforced
endpoint, test these bypass variants:
- Different HTTP method (GET→POST, POST→PUT, etc.)
- URL casing variation (/API/ vs /api/)
- Trailing slash addition/removal
- Path normalization bypass (/./  /../  /;/  /%2f)
- Version downgrade (/v2/→/v1/)
Any non-401/403 response with data = auth bypass finding.
```

---

## Pattern 2: IDOR via Identifier Swap
**Works on:** Every REST API with user-owned resources

**Concept:** Authenticate as User A, access User B's resources by swapping IDs.

**Method:**
1. Auth as Account A, capture all resource IDs in responses
2. Auth as Account B, replay requests with Account A's IDs
3. Test ALL CRUD operations (not just GET — write IDORs pay more)
4. Test both path params (/users/{id}) and query params (?user_id=X)
5. Test request body params ({"owner_id": "victim_id"})

**Prompt template:**
```
Authenticate as Account A and Account B separately. For every endpoint that
references a user-specific resource:
1. Access it normally as Account A — capture the response
2. Access it with Account B's auth but Account A's resource identifiers
3. If data returned matches Account A's data = IDOR confirmed
4. Test GET (read), PUT/PATCH (modify), DELETE (destroy) on each
5. Test with both path parameters and body parameters
Report the exact request diff (only the auth token changed, ID stayed same).
```

---

## Pattern 3: Token Lifecycle Exploitation
**Works on:** Any JWT/PASETO/opaque token auth system

**Concept:** Tokens often survive events that should kill them (logout, password change, permission revocation).

**Method:**
1. Login → capture token
2. Logout → replay old token (should fail, often doesn't)
3. Login → capture token → change password → replay old token
4. Login → capture refresh token → use it → replay the OLD refresh token
5. Send multiple concurrent refresh requests (race condition)

**Prompt template:**
```
Test the complete token lifecycle:
Phase 1 — Logout invalidation:
  Login, capture token. Logout. Replay the old token on a protected endpoint.
  If still returns user data = session not invalidated on logout.
Phase 2 — Password change invalidation:
  Login as Account A (session 1). Login again as Account A (session 2).
  Change password via session 2. Replay session 1's token.
  If still works = sessions survive password change (persistent ATO vector).
Phase 3 — Refresh token rotation:
  Login, get refresh_token (RT1). Refresh → get RT2. Replay RT1.
  If RT1 still mints tokens = no rotation enforcement.
Phase 4 — Refresh token race:
  Send 5-10 concurrent refresh requests with the same RT.
  If multiple succeed = non-atomic rotation (session multiplication).
```

---

## Pattern 4: Path Traversal / File Access
**Works on:** Any endpoint that takes a file path/name parameter

**Concept:** File-serving endpoints often have insufficient path sanitization.

**Method:**
1. Find file download/serve endpoints (CDN, export, download, attachment)
2. Test basic traversal: `../../../etc/passwd`
3. Test WAF bypasses: `%00../`, `..%252f`, `..%c0%af`, `....//`
4. Test across different route prefixes (same handler, different auth)
5. Test file existence oracle (different error for exists vs not-exists)

**Prompt template:**
```
For every endpoint that accepts a file path, name, or key parameter:
1. Baseline: request a known-valid file, capture response class
2. Traversal: ../etc/passwd, ../../etc/hostname, ../../../proc/self/environ
3. WAF bypass variants if basic traversal blocked:
   - Null byte: %00../etc/passwd
   - Double encoding: %252e%252e%252f
   - Unicode: ..%c0%af..%c0%af
   - Mixed: ..;/..;/etc/passwd
4. File existence oracle: compare responses for known-exist vs non-exist paths
5. Cross-prefix: test same endpoint under different service routes
Any file content returned from outside the intended directory = finding.
```

---

## Pattern 5: Pre-Authentication Surface Mining
**Works on:** Any API — the pre-auth surface is often the weakest

**Concept:** Endpoints accessible without auth get less security review.

**Method:**
1. Send requests with NO auth headers at all to every endpoint
2. Classify: 401 (needs auth) vs anything else (pre-auth accessible)
3. For pre-auth endpoints, test for data exposure, injection, abuse
4. Common pre-auth surfaces: register, forgot-password, health checks, public APIs

**Prompt template:**
```
Map the complete pre-authentication attack surface:
1. Send unauthenticated requests (no token/cookie) to ALL known endpoints
2. Classify responses: 401/403 = auth-required, anything else = pre-auth
3. For each pre-auth endpoint, test:
   - Information disclosure (account enumeration, error messages)
   - Input injection (SQLi, XSS, SSTI in registration/search fields)
   - Business logic abuse (unlimited password resets, OTP flooding)
   - Rate limiting (brute-force threshold on login/OTP/reset)
4. Special attention to: /health, /status, /metrics, /info, /swagger
Document the full pre-auth surface map with response classification.
```

---

## Pattern 6: Race Condition on Critical Operations
**Works on:** Any state-changing endpoint (financial, quota, one-time-use)

**Concept:** Send multiple identical requests simultaneously to bypass single-use checks.

**Method:**
1. Identify one-time or limited operations (redeem coupon, transfer funds, cast vote)
2. Prepare N identical requests (N=10-20)
3. Send all simultaneously (HTTP/2 single-packet or concurrent connections)
4. Check if the operation executed multiple times

**Prompt template:**
```
Identify every endpoint with a "once" or "limited" constraint:
- Coupon/promo code redemption
- Fund transfer/withdrawal
- Vote/like/upvote
- Account upgrade/activation
- Invite acceptance
For each, test concurrent execution:
1. Prepare 10 identical valid requests
2. Send all simultaneously via concurrent connections
3. Check if >1 succeeded (multiple 200/201 responses)
4. Verify actual state: was balance deducted once but credited twice?
   Was the coupon used twice? Did votes increment by >1?
Focus on financial operations — highest impact.
```

---

## Pattern 7: API Specification Exploitation
**Works on:** Any API with discoverable documentation

**Concept:** OpenAPI/Swagger specs reveal hidden endpoints, internal fields, and admin operations.

**Method:**
1. Find specs: /openapi.json, /swagger.json, /v3/api-docs, /api-docs
2. Extract all endpoints — compare against what the UI actually uses
3. Find admin/internal endpoints in spec that UI never calls
4. Find hidden request fields (mass assignment candidates)
5. Test deprecated endpoints still routable

**Prompt template:**
```
Discover and exploit API documentation:
1. Probe for specs: /openapi.json, /swagger.json, /v3/api-docs, /swagger-ui.html,
   /redoc, /api-docs, /.well-known/openapi.json, /v2/api-docs
2. For each found spec:
   - Extract ALL endpoint paths
   - Identify endpoints NOT called by the frontend (hidden/admin)
   - Extract request schemas — find optional/hidden fields
   - Find deprecated endpoints still in the spec
3. Test hidden endpoints with valid auth tokens
4. Test mass assignment: send extra fields from the schema that the UI doesn't send
5. Test deprecated endpoints — they often have weaker auth
```

---

## Pattern 8: Header-Based Identity Manipulation
**Works on:** Microservice architectures with internal header trust

**Concept:** Microservices trust internal headers (X-User-ID, X-Account-ID) that an attacker can inject from outside.

**Method:**
1. Auth as Account A
2. Add identity-override headers with Account B's identifiers
3. Common headers: X-User-ID, X-Account-ID, X-Forwarded-User, X-Remote-User
4. Check if response contains Account B's data

**Prompt template:**
```
Test for header-based identity bypass:
1. Authenticate as Account A normally
2. Add these headers with Account B's identifier to every request:
   X-User-ID, X-Account-ID, X-Forwarded-User, X-Remote-User,
   X-Original-User, X-Auth-User, X-Client-ID, X-Tenant-ID,
   X-Organization-ID, X-Request-User
3. For each endpoint, compare:
   - Response WITHOUT identity header (baseline — Account A data)
   - Response WITH identity header set to Account B
4. Any change in returned data = header injection identity bypass
5. Also test: X-Forwarded-For, X-Real-IP for IP-based access control bypass
```

---

## Pattern 9: Version/Shadow API Discovery
**Works on:** Any versioned API

**Concept:** Old API versions often have weaker security than current versions.

**Method:**
1. For each known endpoint, test version variants (/v1/, /v2/, /v3/, no version)
2. Compare auth enforcement between versions
3. Compare input validation between versions
4. Test if old version has fields/data the new version redacts

**Prompt template:**
```
For each known endpoint in the current API version:
1. Replace version prefix: /v2/users → /v1/users, /v3/users, /users (no version)
2. Test each variant: does it respond? (non-404 = alive)
3. For alive old-version endpoints, compare with current:
   - Auth: does old version accept expired/no token?
   - Rate limit: does old version lack rate limiting?
   - Validation: does old version accept payloads current rejects?
   - Fields: does old version return extra fields (PII, internal data)?
4. Any security regression going to older version = finding
Also test: /api/beta/, /api/internal/, /api/legacy/, /api/staging/
```

---

## Pattern 10: Spring/Java-Specific Attacks
**Works on:** Spring Boot, Spring Cloud Gateway, any Java web app

**Concept:** Spring Boot has well-known attack surfaces (actuator, heapdump, error handling).

**Method:**
1. Actuator sweep on all hosts: /actuator, /actuator/env, /actuator/heapdump, /actuator/health, /actuator/mappings
2. Heapdump analysis for credentials
3. Whitelabel error page information disclosure
4. Spring Cloud Gateway route discovery

**Prompt template:**
```
Spring Boot specific testing:
1. Actuator sweep on EVERY discovered host:
   /actuator, /actuator/health, /actuator/env, /actuator/heapdump,
   /actuator/mappings, /actuator/configprops, /actuator/beans,
   /actuator/info, /actuator/metrics, /actuator/loggers,
   /actuator/httptrace, /actuator/conditions, /actuator/threaddump
   Also try: /manage/, /management/, /admin/ prefixed variants
2. If heapdump accessible: download and analyze for:
   - Database credentials
   - API keys / tokens
   - Internal service URLs
3. Error handler testing:
   - Trigger 500 errors with malformed requests
   - Check if stack traces leak class names, file paths, queries
4. If Spring Cloud Gateway:
   - /actuator/gateway/routes for route configuration
   - Path predicate bypass variants
```
