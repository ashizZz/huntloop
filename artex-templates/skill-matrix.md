# ARTEX Skill Selection Matrix

## How to Use
1. Identify your target's tech stack
2. Look up recommended skills per tech stack
3. Select skills for your task type
4. Use >=5 skills per phase (ARTEX requirement)

---

## By Tech Stack

### Spring Boot / Spring Cloud Gateway
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-springboot` | Actuator, heapdump, env exposure, error handler info leak |
| `hunt-auth-bypass` | Per-route security config — gaps in SecurityFilterChain |
| `hunt-api-misconfig` | OpenAPI/Swagger exposure, mass assignment via JPA entities |
| `hunt-session` | Stateless token issues, refresh token lifecycle |
| `hunt-lfi` | Resource handlers, file download endpoints |
| `hunt-xxe` | XML parsers in upload/import endpoints |

**eSewa-proven patterns:**
- PasetoRelay/security filter per-route gaps
- Path predicate bypass (hyphen variant, trailing slash)
- Actuator on auxiliary hosts (reports, staging)
- Heapdump credential extraction
- Cross-service-prefix auth inconsistency

### Django / DRF (Python)
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-auth-bypass` | ViewSet permission_classes misconfiguration |
| `hunt-idor` | Auto-generated ViewSets often miss object-level perms |
| `hunt-api-misconfig` | DRF browsable API, schema exposure, CORS |
| `hunt-sqli` | .raw() queries, .extra(), RawSQL |
| `hunt-ssti` | Jinja2/Django template injection if user input in templates |
| `hunt-session` | Django session middleware, cookie-based auth |

**Key patterns:**
- ModelViewSet without get_queryset filtering = IDOR
- @api_view without @permission_classes = no auth
- DEBUG=True in production = settings/stack trace exposure
- /admin/ accessible = Django admin panel

### Laravel (PHP)
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-laravel` | APP_KEY exposure, debug mode, Telescope/Horizon |
| `hunt-auth-bypass` | Middleware ordering, gate/policy bypasses |
| `hunt-sqli` | whereRaw(), DB::raw(), Eloquent edge cases |
| `hunt-idor` | Route model binding without policy checks |
| `hunt-deserialization` | PHP unserialize gadget chains |
| `hunt-session` | Laravel session driver misconfig |

**Key patterns:**
- .env file exposure (/..env, debug page)
- APP_DEBUG=true → stack traces with secrets
- Telescope dashboard (/telescope) unauthenticated
- Mass assignment via $fillable missing fields

### Express / Node.js
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-nodejs` | Prototype pollution, path traversal, SSRF |
| `hunt-auth-bypass` | Middleware ordering, JWT none algorithm |
| `hunt-nosqli` | MongoDB operator injection ($gt, $ne) |
| `hunt-idor` | Missing ownership checks in route handlers |
| `hunt-ssti` | Pug/EJS/Handlebars template injection |
| `hunt-ssrf` | axios/node-fetch with user-controlled URLs |

**Key patterns:**
- Prototype pollution via JSON merge
- Path.join() traversal with ../
- JWT alg:none if jsonwebtoken < 9.x
- MongoDB query operator injection in req.body

### Next.js
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-nextjs` | Server actions, middleware bypass, SSRF |
| `hunt-auth-bypass` | Middleware.ts bypass via path tricks |
| `hunt-ssrf` | Server-side fetch in getServerSideProps |
| `hunt-idor` | API routes without auth checks |
| `hunt-source-leak` | _next/data exposure, source maps |
| `hunt-dom` | Client-side XSS in hydration |

**Key patterns:**
- middleware.ts bypass via /_next/ prefix or %2f encoding
- Server Action parameter tampering
- _next/data/{buildId}/page.json data exposure
- .env.local secrets in client bundle

### ASP.NET
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-aspnet` | ViewState, Blazor, Elmah, misconfig |
| `hunt-auth-bypass` | [AllowAnonymous] on sensitive controllers |
| `hunt-deserialization` | BinaryFormatter, ViewState deserialization |
| `hunt-sqli` | String concatenation in EF Core raw queries |
| `hunt-idor` | Missing [Authorize] on controller actions |
| `hunt-xxe` | XmlSerializer, XDocument without settings |

**Key patterns:**
- ViewState MAC validation disabled = RCE
- Elmah.axd error log exposure
- /swagger, /_configuration, /health endpoints
- Blazor WASM dll download + decompile

### FastAPI (Python)
**Highest yield skills:**
| Skill | Why |
|-------|-----|
| `hunt-api-misconfig` | Auto-generated /docs, /redoc, /openapi.json |
| `hunt-auth-bypass` | Dependency injection auth bypass |
| `hunt-idor` | Path parameter direct DB query |
| `hunt-sqli` | SQLAlchemy text() with format strings |
| `hunt-ssrf` | httpx/aiohttp user URL fetch |
| `hunt-source-leak` | OpenAPI schema over-exposure |

**Key patterns:**
- /docs and /openapi.json in production
- Missing Depends(auth) on route
- Pydantic model field exposure (extra fields accepted)

---

## By Auth Mechanism

### JWT (JSON Web Tokens)
```
hunt-jwt-crypto      — alg:none, key confusion, weak HMAC key
hunt-auth-bypass     — missing signature validation
hunt-session         — no exp, no jti, no revocation
hunt-api-misconfig   — JWKS endpoint exposure
hunt-brute-force     — weak signing key brute-force
```

### PASETO
```
hunt-auth-bypass     — version downgrade, key exposure
hunt-session         — token replay, no rotation
hunt-springboot      — if Spring-based (common with PASETO)
hunt-api-misconfig   — token scope/audience bypass
```

### Session Cookies
```
hunt-session         — fixation, no invalidation, weak entropy
hunt-csrf            — if SameSite not strict
hunt-xss             — cookie theft via XSS
hunt-auth-bypass     — session prediction, weak randomness
```

### OAuth 2.0
```
hunt-oauth           — redirect_uri manipulation, PKCE bypass, state theft
hunt-auth-bypass     — scope escalation, implicit flow abuse
hunt-csrf            — state parameter missing
hunt-open-redirect   — redirect_uri open redirect chain
```

### API Keys
```
hunt-auth-bypass     — key in URL/logs/JS bundles
hunt-source-leak     — hardcoded keys in frontend
hunt-brute-force     — key enumeration if pattern predictable
hunt-api-misconfig   — key scope too broad
```

---

## By API Style

### REST API
```
hunt-idor, hunt-auth-bypass, hunt-api-misconfig, hunt-brute-force, hunt-business-logic
```

### GraphQL
```
hunt-graphql, hunt-fintech-graphql, hunt-idor, hunt-auth-bypass, hunt-api-misconfig
```

### gRPC
```
hunt-grpc, hunt-auth-bypass, hunt-api-misconfig, hunt-deserialization, hunt-misc
```

---

## By WAF

### Cloudflare
```
hunt-auth-bypass     — bypass via origin IP discovery
hunt-ssrf            — internal requests bypass CF
hunt-api-misconfig   — API endpoints may not be proxied
Bypass: Origin IP via DNS history, cert transparency, mail headers
```

### F5 BIG-IP ASM
```
hunt-lfi             — %00 null byte bypass, double encoding
hunt-auth-bypass     — per-policy route coverage gaps
hunt-api-misconfig   — /mgmt endpoint if exposed
Bypass: encoding tricks, chunked transfer, unicode normalization
```

### AWS WAF
```
hunt-sqli            — case variation, comment insertion
hunt-xss             — attribute-based, event handler variants
hunt-lfi             — URL encoding bypass
Bypass: rate-rule evasion via distributed sources
```

---

## Universal "Always Include" Skills

These produce findings regardless of tech stack:
```
hunt-auth-bypass     — always (every app has auth boundaries)
hunt-idor            — always (every app has user-owned resources)
hunt-api-misconfig   — always (every API has config to get wrong)
hunt-misc            — always (catch-all for edge cases)
hunt-business-logic  — when financial/state-changing operations exist
hunt-brute-force     — when login/OTP/reset endpoints exist
hunt-session         — when any session/token mechanism exists
```

---

## Skill Combo Quick Reference

### Minimum Viable Task (5 skills)
```
hunt-auth-bypass, hunt-idor, hunt-api-misconfig, hunt-session, hunt-misc
```

### Auth-Heavy Task (7 skills)
```
hunt-auth-bypass, hunt-session, hunt-brute-force, hunt-ato, hunt-forgot-password, hunt-mfa-bypass, hunt-misc
```

### IDOR-Heavy Task (6 skills)
```
hunt-idor, hunt-auth-bypass, hunt-api-misconfig, hunt-business-logic, hunt-source-leak, hunt-misc
```

### Injection-Heavy Task (7 skills)
```
hunt-sqli, hunt-xss, hunt-ssti, hunt-xxe, hunt-rce, hunt-dom, hunt-misc
```

### File/SSRF Task (6 skills)
```
hunt-lfi, hunt-xxe, hunt-ssrf, hunt-file-upload, hunt-auth-bypass, hunt-misc
```

### Recon Task (7 skills)
```
hunt-springboot (or tech-specific), hunt-shadow-api, hunt-subdomain, hunt-api-misconfig, hunt-source-leak, hunt-ssrf, hunt-misc
```

### Financial/Business Logic Task (7 skills)
```
hunt-business-logic, hunt-race-condition, hunt-idor, hunt-auth-bypass, hunt-brute-force, hunt-captcha-bypass, hunt-misc
```

### GraphQL Task (6 skills)
```
hunt-graphql, hunt-fintech-graphql, hunt-idor, hunt-auth-bypass, hunt-api-misconfig, hunt-misc
```
