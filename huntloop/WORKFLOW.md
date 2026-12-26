# HuntLoop VAPT Workflow — AI Copilot Edition

A complete, target-agnostic penetration testing workflow built on two pillars:
**manual-first feature testing** (zseano's methodology) and **AI-augmented automation**
(Claude-BugHunter + ARTEX). Walk through each phase with Claude Code or Kimi as your
copilot.

**Core philosophy:** "Where there's a filter, there's usually a bypass." — zseano

**Based on:** Zseano's 3-step methodology (Feel → Expand → Repeat),
Claude-BugHunter's hunt-dispatch skill routing, and 60+ hunt-* vulnerability skills.

---

## Engagement Setup

### Step 0 — Mode Confirmation (mandatory, before anything else)

Confirm the engagement type. The same target produces different deliverables depending
on mode.

```
Ask your copilot:
"This is a [bug-bounty / red-team / WAPT / internal-audit] engagement
 against [target]. Scope: [wildcard / specific hosts / API-only]."
```

| Mode | Findings accepted | Rejected |
|------|-------------------|----------|
| Bug bounty | Impact-demonstrated bugs with full chain | Hygiene-only (EoL, missing headers, stack traces without exploit) |
| Red team | Everything — hygiene + recon + IoCs + defensive observations | Nothing |
| WAPT | Per SoW — usually hygiene + impact + recon | Out-of-scope assets |
| Internal audit | Compliance-mapped findings (PCI / ISO / NIST) | Findings without control-mapping |

### Step 1 — Scope Definition & Prior Research

Define what is in-scope before any HTTP touch.

```
Copilot creates: targets/<target>/scope.md

In-scope:
  - example.com (apex + subdomains)
  - *.example.com
  - api.example.com
  - 10.0.0.0/8 (if internal)

Out-of-scope:
  - third-party services (CDN origins you don't own)
  - staging.example.com (unless explicitly listed)
```

**Before touching the target, research it:**
```
[ ] Search disclosed reports (HackerOne Hacktivity, Bugcrowd, Google: "site:hackerone.com <target>")
[ ] Read the program policy — what's excluded? What's explicitly rewarded?
[ ] Check changelogs, release notes, blog posts for recent feature launches
[ ] Search GitHub for "<target>" api_key, api_secret, password, admin_password
[ ] Google dork: site:<target> login OR register OR upload OR api OR developer
[ ] Check if previous researchers wrote public methodologies or bug writeups for this target
```

**Scope is enforced deterministically — deny wins, default deny.**

### Step 2 — Session Setup

```
mkdir -p targets/<target>/{recon,scans,findings,reports,notes,wordlists}

cat > targets/<target>/target.env << 'EOF'
TARGET_NAME="example"
TARGET_DOMAIN="example.com"
KNOWN_ENDPOINTS="https://example.com,https://api.example.com"
TECH_STACK="unknown"
AUTH_TYPE="unknown"
EOF
```

**Two-account rule:** Create two test accounts at the same privilege level (Account A
and Account B). Most IDOR, auth, and session tests require proving cross-user access.

**Notes file — start immediately:**
```
cat > targets/<target>/notes/session-notes.md << 'EOF'
# Session Notes — <target>
## Date: $(date +%Y-%m-%d)
## Interesting behaviors:
## Parameters discovered:
## Filters found (potential bypasses):
## Custom wordlist additions:
## Questions to investigate:
EOF
```

Notes are not optional. Write them continuously. Every parameter, every filter, every
"weird" behavior goes in the notes. This is your compounding advantage over time.

---

## Phase 1 — Getting a Feel for Things (Manual-First)

**Goal:** Understand the application like its developer does. Find bugs by testing
features in front of you, not by running tools.

**Time allocation:**

| Engagement | Manual exploration | Tool scanning |
|---|---|---|
| Bug bounty (narrow scope) | 60% | 40% |
| Bug bounty (wide scope) | 40% | 60% |
| Red team (wide scope) | 30% | 70% |
| WAPT (asset list provided) | 50% | 50% |

**Rule:** Tools run in the background while you test manually. Never sit idle
waiting for a scan to complete.

### 1.1 — First Pass: Browse Like a User

Before ANY tools, open the application in a browser with Burp Suite proxying.
Browse every visible feature as a normal user. The goal is to understand:

- What does this application DO?
- Who is the target user?
- What are the main features?
- What data can I create, read, update, delete?
- Where does user input get processed?

```
Checklist — first 30 minutes:
[ ] Register an account (note what fields are required, what characters are allowed)
[ ] Complete profile setup (note upload features, field types, reflection points)
[ ] Use the main feature of the site (the thing the company built this for)
[ ] Find developer/API documentation (often linked in footer or /docs /developers)
[ ] Check mobile vs desktop — different UI often means different API endpoints
[ ] Note every parameter name you see in Burp's HTTP history
```

### 1.2 — Feature-by-Feature Testing Checklist

Test each feature area systematically. For each, you're asking: "What did the
developer assume? Can I break that assumption?"

#### Registration Flow

```
[ ] What characters are allowed in username? (Try: ' " < > {{ }} ${ } | ; & `)
[ ] What characters are allowed in email? (Try: test+tag@example.com, test@test@example.com)
[ ] Is there a CAPTCHA? Can I register without it? (Remove the captcha field entirely)
[ ] Can I register with a phone number instead? Different flow = different security
[ ] Is there email verification? What happens if I skip it and go directly to /dashboard?
[ ] What does the mobile app registration flow look like? (Often a completely different API)
[ ] Can I use social login (Google, Facebook, Apple)? Test the OAuth flow
[ ] Rate limit on registration? (Try 50 rapid registrations — if no limit, report it)
[ ] After registration, what's the FIRST request the app makes? (GDPR consent, device registration
    — these one-time requests are often vulnerable and easily missed)
```

#### Login Flow

```
[ ] Is there a redirect parameter after login? (?next=, ?redirect=, ?returnUrl=)
    → If yes, test for open redirect: ?next=//evil.com, ?next=https://evil.com
    → Chain: open redirect + OAuth = token theft = ATO (Critical)
[ ] What happens with wrong password? (Different error for valid vs invalid user = user enum)
[ ] Can I bypass login entirely? (Try accessing /dashboard, /api/me directly)
[ ] Host header poisoning on login: does the app use the Host header in links?
[ ] Null byte in password field: password%00anything — does it truncate?
[ ] Can I login via GET request? (Some apps accept both GET and POST)
[ ] Session fixation: does the session cookie change after login?
[ ] Is there 2FA? What happens if I remove the 2FA parameter from the request?
```

#### Account Update / Profile

```
[ ] Can I change my email without re-entering password? (CSRF + email change = ATO)
[ ] File upload in avatar/profile — test: SVG (XSS), HTML, PHP, .aspx, double extension
[ ] Where does my input get reflected? (Profile page, comments, admin panel?)
    → Context matters: reflected inside <input value="HERE"> vs <div>HERE</div>
    → Inside JavaScript: var x = "HERE" → try: ";alert(1)//
[ ] CSRF on profile update? (Remove CSRF token, send from different origin)
[ ] Mass assignment: add extra fields to the update request (role=admin, is_admin=true, verified=true)
[ ] What if I update another user's profile by changing the user_id in the request? (IDOR)
```

#### Developer Tools / API Features

```
[ ] Does the site have webhooks? (SSRF gold mine — webhook URL = you control the destination)
    → Set webhook to your Burp Collaborator/interactsh URL
    → Set webhook to http://169.254.169.254/latest/meta-data/ (AWS metadata)
    → Set webhook to http://127.0.0.1:PORT (internal service discovery)
[ ] OAuth app creation? (Test redirect_uri validation, scope escalation)
[ ] API key management? (Can you see/use another user's API key?)
[ ] API documentation? (swagger.json, openapi.json — often exposes internal endpoints)
[ ] Developer console / API playground? (Test for SSRF on any URL input field)
```

#### Main Feature of the Site

```
[ ] What is the MAIN thing this application does? (The feature the company sells)
    → This feature gets the most developer attention AND the most complex code
    → Complex code = more edge cases = more bugs
[ ] Does it have privacy settings (public/private)? Test if "private" is really private
[ ] Does it have different permission levels (admin/moderator/user/guest)?
    → Can a guest make API calls only moderator should? (Broken access control)
    → Your eyes should light up when you see multiple permission levels
[ ] What features are available on mobile that aren't on desktop? (Or vice versa?)
    → Mobile apps often call older API versions with weaker security
[ ] What are the OLDEST features? (Old code = old bugs = less testing = more vulnerabilities)
    → Research the company's history — features they launched years ago
[ ] What NEW features are coming? (Follow their Twitter, signup for newsletter)
    → New features pushed fast = less security review
    → Can you find references to unreleased features in JS files? (true→false toggle)
```

#### Payment Features

```
[ ] What features unlock with a paid account? Can I access them without paying?
    → Try direct API calls to paid-tier endpoints with a free account
[ ] Is payment info in the HTML DOM? (Chain XSS → leak payment data for higher impact)
[ ] Different payment options for different countries? (Country-switching can bypass verification)
[ ] Test with sandbox/test credit card numbers — are they blocked?
    → If not: bypass payment verification with always-true sandbox cards
```

### 1.3 — Filter Hunting: The Core Mindset

Every time you find a filter or restriction, your job is to bypass it.

```
Filter Discovery → Bypass Methodology:

1. Find the filter:
   - Input rejected? What error message? What character/pattern was blocked?
   - Request blocked by WAF? What rule triggered?
   - Feature restricted? What check is in place?

2. Understand the filter:
   - Is it client-side only? (Remove JS, send request directly)
   - Is it a blocklist or allowlist? (Blocklists always have gaps)
   - Is it applied before or after processing? (Encoding bypass)
   - Does it apply to GET and POST? ($_GET vs $_POST — test both!)

3. Bypass the filter:
   - Encoding: URL encode, double URL encode, Unicode, hex
   - Case variation: <SCRIPT>, <ScRiPt>, <script>
   - Alternative syntax: <img onerror=alert(1)> instead of <script>
   - Null bytes: input%00<script> (truncation bypass)
   - Content-type: change application/json to application/x-www-form-urlencoded
   - HTTP method: GET blocked? Try POST. POST blocked? Try PUT.
   - Protocol: http blocked? Try https://, //, data:, javascript:
```

**Key principle:** Where a developer builds a filter, they reveal a vulnerability class.
If they filter `<script>`, XSS is probably possible somewhere. If they filter `../`,
path traversal is a concern. The filter IS the map to the vulnerability.

### 1.4 — Developer Psychology: Reverse-Engineering Their Thinking

Developers are humans with patterns. When you find one bug, it tells you about
the developer's blind spots:

```
What you found                          What it tells you
─────────────────────────────────────────────────────────────────
Bug fixed on /endpoint-a                Same bug likely exists on /endpoint-b, -c, -d
  only after your report                (they fix what you report, not the root cause)

IDOR on GET /api/user/1                The developer probably forgot auth checks on
                                       POST, PUT, DELETE for the same resource too

Patch introduced a "hash" parameter    Try causing an error (change GET→POST) — error
  for auth                             messages often leak the hash value

XSS filter blocks <script>             Try <img onerror>, <svg onload>, event handlers
                                       — the filter reveals they know about XSS but
                                       built a blocklist, not an allowlist

CSRF token present but accepts blank   Site-wide issue — every feature probably has
                                       the same flaw (they used a shared framework)

Different coding style on endpoint X   Different developer — different security level.
  (user_id vs userId)                  Test X more aggressively

Commented-out code in JS files         Pre-release feature — can you enable it?
                                       (Change false→true in parameters)
```

**Use patch information:** When a company fixes your bug, study HOW they fixed it.
Their patch reveals their security thinking and often introduces new bypass opportunities.

---

## Phase 2 — Expanding the Attack Surface

**Goal:** Find what's hidden. Subdomains, old endpoints, forgotten files, shadow APIs.
Run tools while continuing manual testing from Phase 1.

### 2.1 — Subdomain Enumeration

```bash
subfinder -d $TARGET -silent -all | anew targets/$TARGET/recon/subdomains.txt
assetfinder --subs-only $TARGET | anew targets/$TARGET/recon/subdomains.txt
echo "[+] Subdomains: $(wc -l < targets/$TARGET/recon/subdomains.txt)"
```

### 2.2 — DNS Resolution + Live Host Discovery

```bash
cat targets/$TARGET/recon/subdomains.txt \
  | httpx -silent -status-code -title -tech-detect -follow-redirects \
  | tee targets/$TARGET/recon/live-hosts.txt
echo "[+] Live hosts: $(wc -l < targets/$TARGET/recon/live-hosts.txt)"
```

### 2.3 — Google Dorking (High-Value, Low-Effort)

Google is one of the best spiders in the world. Dork while tools run in the background.

```
# Dork for functionality (subdomains/endpoints with features to test)
site:<target> inurl:login OR register OR upload OR api OR developer
site:<target> inurl:profile OR user OR comment OR feedback OR contact
site:<target> inurl:signup OR join OR careers OR affiliate OR mobile

# Dork for file extensions (reveals tech stack → informs wordlist choice)
site:<target> ext:php OR ext:aspx OR ext:jsp OR ext:xml OR ext:bak OR ext:txt

# Dork for sensitive files
site:<target> ext:env OR ext:log OR ext:sql OR ext:conf
site:<target> inurl:admin OR dashboard OR jenkins OR grafana

# GitHub dorking (secrets, internal endpoints)
"<target>" api_key OR api_secret OR apiKey OR password OR admin_password
"<target>" internal OR staging OR dev OR secret

# Don't forget: scroll to the last page of Google results and click
# "repeat the search with the omitted results included" — more results appear.
# Also: Google results on mobile user-agent differ from desktop — check both.
```

Use `-keyword` to filter out noise as you go. There's no silver bullet — be creative
and dork for whatever makes sense for this target.

### 2.4 — WaybackMachine: Old Endpoints Still Live

Historical URLs are gold. Old code = old bugs = less testing = more vulnerabilities.

```bash
# Historical URLs (forgotten endpoints — high value)
echo $TARGET | gau --subs | anew targets/$TARGET/recon/urls.txt

# WaybackMachine for old robots.txt (reveals formerly-hidden paths)
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/robots.txt&output=json&collapse=urlkey" \
  | jq -r '.[][2]' | sort -u > targets/$TARGET/recon/wayback-robots.txt

# WaybackMachine for old swagger/API specs
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*swagger*&output=json&collapse=urlkey" \
  | jq -r '.[][2]' | sort -u > targets/$TARGET/recon/wayback-swagger.txt
```

**Key insight:** Files referenced in old robots.txt are often still present today.
These files contain old forgotten code which is likely vulnerable.

### 2.5 — Active Crawl + JS Analysis

```bash
# Active crawl (JS-rendered pages)
cat targets/$TARGET/recon/live-hosts.txt | awk '{print $1}' \
  | katana -d 3 -jc -kf all -silent | anew targets/$TARGET/recon/urls.txt

echo "[+] Total URLs: $(wc -l < targets/$TARGET/recon/urls.txt)"
```

**JS file deep-dive (do this on the SECOND pass, not the first):**

```bash
# Download all JS files
cat targets/$TARGET/recon/urls.txt | grep "\.js$" | sort -u \
  > targets/$TARGET/recon/js-files.txt

# Search for hidden endpoints, secrets, internal APIs
while read jsurl; do
  curl -s "$jsurl" | grep -oE \
    "(api_key|apikey|secret|password|token|access_key|private_key|client_secret)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9+/=_\-]{10,}"
done < targets/$TARGET/recon/js-files.txt > targets/$TARGET/recon/js-secrets.txt

# Look for endpoint patterns in JS
while read jsurl; do
  curl -s "$jsurl" | grep -oE '"/api/[^"]*"' | sort -u
done < targets/$TARGET/recon/js-files.txt > targets/$TARGET/recon/js-endpoints.txt
```

**Critical insight:** Some targets use unique JS files per endpoint, containing
endpoint-specific code and sometimes developer notes. After your first pass,
go back through each endpoint and VIEW THE HTML SOURCE — you may discover
JS files you missed. Build a script to monitor these JS files daily for changes.
When code appears in JS before a feature is released, you can test it before
anyone else.

### 2.6 — Port Scanning

```bash
naabu -list targets/$TARGET/recon/subdomains.txt -top-ports 1000 \
  -o targets/$TARGET/recon/open-ports.txt
nmap -sV -sC --top-ports 1000 -oN targets/$TARGET/recon/nmap-services.txt <interesting-host>
```

### 2.7 — Robots.txt on Every Subdomain

Robots.txt contains paths the site owner does NOT want indexed — often revealing
internal tools, admin panels, and third-party software.

```bash
cat targets/$TARGET/recon/live-hosts.txt | awk '{print $1}' | while read host; do
  RESP=$(curl -s -o /tmp/robots_check -w "%{http_code}" --max-time 5 "$host/robots.txt")
  if [ "$RESP" = "200" ]; then
    echo "[+] $host/robots.txt"
    cat /tmp/robots_check >> targets/$TARGET/recon/all-robots.txt
    echo "--- $host ---" >> targets/$TARGET/recon/all-robots.txt
  fi
done
```

Look for: dev, prod, qa, admin, internal keywords in subdomain names.
Prioritize subdomains with FUNCTIONALITY to play with, not just static pages.

### 2.8 — Directory Fuzzing

```bash
ffuf -u "https://$TARGET/FUZZ" -w /usr/share/wordlists/dirb/common.txt \
  -mc 200,301,302,403 -ac -o targets/$TARGET/recon/fuzzed-paths.json \
  -of json -t 40
```

**Don't blindly use wordlists.** Build custom wordlists from what you discover:

```bash
# Build a custom wordlist from discovered parameters and endpoints
cat targets/$TARGET/recon/urls.txt | unfurl paths | sort -u \
  > targets/$TARGET/wordlists/custom-paths.txt
cat targets/$TARGET/recon/urls.txt | unfurl keys | sort -u \
  > targets/$TARGET/wordlists/custom-params.txt
```

Custom wordlists built from the target itself yield better results than generic ones.
Every parameter name, every endpoint path, every directory name goes into your wordlist.

### 2.9 — URL Classification by Bug Class

```bash
cat targets/$TARGET/recon/urls.txt | grep -E "(\?|&)(id|uid|user_id|order_id|account)=" \
  > targets/$TARGET/recon/idor-candidates.txt
cat targets/$TARGET/recon/urls.txt | grep -E "(\?|&)(url|redirect|next|return|dest|forward|callback)=" \
  > targets/$TARGET/recon/ssrf-redirect-candidates.txt
cat targets/$TARGET/recon/urls.txt | grep -E "(\?|&)(q|search|query|s|keyword|input)=" \
  > targets/$TARGET/recon/xss-sqli-candidates.txt
cat targets/$TARGET/recon/urls.txt | grep -E "/api/|/v1/|/v2/|/graphql|/rest/|/gql" \
  > targets/$TARGET/recon/api-endpoints.txt
cat targets/$TARGET/recon/urls.txt | grep -E "/(upload|import|attach|file|avatar|image)" \
  > targets/$TARGET/recon/upload-candidates.txt
```

### 2.10 — Nuclei Vulnerability Scan

```bash
nuclei -l targets/$TARGET/recon/live-hosts.txt \
  -severity critical,high,medium \
  -o targets/$TARGET/recon/nuclei-findings.txt

nuclei -l targets/$TARGET/recon/live-hosts.txt \
  -t ~/nuclei-templates/cves/ -severity critical,high \
  -o targets/$TARGET/recon/nuclei-cves.txt
```

### 2.11 — Source Leak Quick Wins (30 seconds, often Critical)

```bash
for PROBE_PATH in /.env /.env.production /.git/HEAD /swagger.json /api-docs \
         /openapi.json /actuator /actuator/env /actuator/heapdump \
         /.DS_Store /package.json /composer.json /build-info.json \
         /v1/swagger.json /v2/swagger.json /.git/config; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "https://$TARGET$PROBE_PATH")
  [ "$STATUS" = "200" ] && echo "[+] HIT $STATUS: https://$TARGET$PROBE_PATH"
done | tee targets/$TARGET/recon/source-leaks.txt

# Check source maps on main JS bundles
curl -s "https://$TARGET/" | grep -oP 'src="(/[^"]*\.js)"' | while read js; do
  MAP=$(curl -s "https://$TARGET${js}" 2>/dev/null | tail -1 | grep -oP 'sourceMappingURL=\K\S+')
  [ -n "$MAP" ] && echo "[+] Source map: $TARGET${js}.map"
done | tee -a targets/$TARGET/recon/source-leaks.txt
```

### 2.12 — DNS & TLS Quick Checks

```bash
dig TXT _dmarc.$TARGET +short | tee targets/$TARGET/recon/dmarc.txt
dig TXT $TARGET +short | grep "v=spf1" | tee targets/$TARGET/recon/spf.txt
[ -z "$(cat targets/$TARGET/recon/dmarc.txt 2>/dev/null)" ] && echo "[!] MISSING DMARC"
grep -q "+all" targets/$TARGET/recon/spf.txt 2>/dev/null && echo "[CRITICAL] SPF +all — email spoofing"
grep -q "p=none" targets/$TARGET/recon/dmarc.txt 2>/dev/null && echo "[HIGH] DMARC p=none — no enforcement"

HSTS=$(curl -sI "https://$TARGET/" | grep -i "strict-transport-security")
[ -z "$HSTS" ] && echo "[!] MISSING HSTS: $TARGET"

for NS in $(dig NS $TARGET +short 2>/dev/null); do
  AXFR=$(dig AXFR $TARGET @$NS 2>/dev/null | grep -v "^;" | grep -v "^$")
  [ -n "$AXFR" ] && echo "[CRITICAL] AXFR SUCCESS via $NS"
done
```

### 2.13 — Subdomain Takeover Check

```bash
subzy run --targets targets/$TARGET/recon/subdomains.txt \
  --output targets/$TARGET/recon/takeover-candidates.txt
```

### 2.14 — Second Pass: Go Through Everything Again

After expanding your attack surface, go back through the main application AGAIN.

```
On your second pass, focus on:
[ ] View HTML source of every endpoint (look for unique JS files per endpoint)
[ ] Check for commented-out code in JS files (references to unreleased features)
[ ] Test endpoints discovered via dorking/wayback that weren't in the original UI
[ ] Parameter mining: test discovered parameters across multiple endpoints
    → /endpoint1?param1=xss"&param2=xss"&param3=xss"
    → Lots of endpoints × lots of common parameters = bugs
[ ] Test GET vs POST for every interesting endpoint (vulnerable in POST but not GET?)
[ ] Check mobile API endpoints against desktop endpoints (different auth checks?)
```

**You can never find everything on your first look.** The more you look, the more
you learn. Some researchers go through the same target 50+ times.

### Recon Decision Table

| What you find | Next action |
|---|---|
| Live subdomains with tech stack | Phase 3 (Fingerprint + Map) |
| Known software (WordPress, Jira) | Check CVEs + defaults immediately |
| Cloud resources (S3, Firebase) | Test permissions (read/write/list) |
| Nuclei critical/high findings | Validate immediately — a confirmed Critical in first 30 min is worth more than a complete asset list |
| Subdomain takeover candidate | Act immediately — claim before someone else does |
| Source leak (.env, .git, swagger) | Read contents NOW — often leads to Critical |
| Old endpoint from WaybackMachine | Test it — old code = old bugs |
| JS file with commented-out code | Investigate — may reference unreleased features |
| Nothing after 5 min on a host | Skip, try next host (5-minute rule) |

---

## Phase 3 — Fingerprint & Attack Surface Mapping

**Goal:** Know the app like its developer. Build a mental model and prioritize attacks.

### 3.1 — 404 Baseline (mandatory before any path probing)

Many modern apps return HTTP 200 with an SPA shell for paths that don't exist.

```bash
for H in $HOSTS; do
  for P in /zzz-nope-12345 /qqq-other-98765; do
    curl -sk -m 12 -o /tmp/b -w "%{http_code} %{size_download} " "https://$H$P"
    shasum /tmp/b | cut -c1-12
  done
done
```

**Rule:** No path is "found" until its response differs from the control.

### 3.2 — Technology Fingerprint

```bash
for H in $HOSTS; do
  curl -sSL -m 12 -D - -o /tmp/fp_body "https://$H" 2>/dev/null
  grep -aoE '__NEXT_DATA__|VIEWSTATE|laravel_session|Ignition|/actuator|application/grpc|socket\.io|swagger' \
    /tmp/fp_body | sort -u
done
```

### 3.3 — Fingerprint → Skill Routing

Match fingerprint signals to vulnerability classes:

```
Signal                                      Focus Area
─────────────────────────────────────────────────────────────────
__NEXT_DATA__ | /_next/ | buildId        →  Next.js (middleware bypass, SSRF)
VIEWSTATE | rO0AB                        →  Deserialization
laravel_session | Ignition               →  Laravel (debug mode, env leak)
/actuator | Whitelabel                   →  Spring Boot (actuator, SpEL)
X-Powered-By: Express                   →  Node.js (prototype pollution, SSRF)
application/grpc | :50051                →  gRPC (reflection, auth bypass)
socket.io | ws://                        →  WebSocket (CSWSH, auth bypass)
okta.com | auth0.com                     →  SSO/OAuth attacks
/graphql                                 →  GraphQL (introspection, IDOR, injection)
swagger.json | openapi.json              →  API misconfig, shadow APIs
Set-Cookie without HttpOnly/Secure       →  Session management
?redirect= | ?next= | ?url=             →  Open redirect → OAuth chain
```

### 3.4 — Application Mapping Checklist

```
[ ] Map all endpoints (from crawl + JS analysis + API docs + dorking)
[ ] Identify auth model (cookie, JWT, OAuth, SAML, API key?)
[ ] Find business-critical flows (payment, registration, password reset, data export)
[ ] Download and analyze JS files for hidden routes, secrets, internal APIs
[ ] Identify roles and permissions (user, admin, moderator, API scopes)
[ ] Note "weird" behaviors (naming anomalies, error diffs, timing anomalies)
[ ] Check for versioned APIs (/v1/ vs /v2/) — old versions often have weaker auth
[ ] Identify GraphQL endpoints and run introspection
[ ] Check robots.txt / sitemap.xml for disallowed internal paths
[ ] Look for admin panels (/admin, /dashboard, /jenkins, /grafana, /kibana)
[ ] Check for WebSocket connections (test if external domains can connect)
```

### 3.5 — Prioritize Attack Surface

```
P1 (start here):
  - Endpoints with ID parameters (IDOR candidates)
  - Auth/OAuth/SSO flows (open redirect → token theft)
  - File upload endpoints
  - Payment/billing/coupon flows
  - Any endpoint where you found a filter (filter = vulnerability nearby)
  - Features with multiple permission levels
  - Mobile-only API endpoints (often weaker auth)
  - GraphQL with introspection enabled

P2 (after P1):
  - Admin panels
  - API endpoints with complex business logic
  - WebSocket endpoints
  - Search/filter endpoints
  - Old/legacy endpoints from WaybackMachine

Kill List (skip):
  - Static content / CDN-only hosts
  - Third-party hosted docs
  - Endpoints returning identical responses regardless of input
```

---

## Phase 4 — ARTEX Task Creation

After manual testing and mapping, create ARTEX autonomous pentest tasks for
systematic coverage of what you couldn't cover manually.

### 4.1 — Use Recon + Manual Findings to Decide Tasks

```
Ask your copilot:
"Based on my manual testing notes and recon results, what ARTEX tasks
 should we create? I found [filters/behaviors/endpoints] during manual
 testing — prioritize related vulnerability classes."
```

### 4.2 — HuntLoop Task Planning

```bash
./artex.sh init <target>
./artex.sh plan <target> --show
```

### 4.3 — Deploy Tasks to ARTEX

```bash
./artex.sh deploy <target>
./artex.sh deploy <target> --task=injection
```

### 4.4 — Monitor ARTEX Tasks

```bash
./artex.sh monitor <target>
./artex.sh status <target>
./artex.sh loop <target> --max-rounds=5
```

---

## Phase 5 — Manual Vulnerability Hunting

While ARTEX handles systematic scanning, manually hunt the complex vulnerabilities
that require human judgment.

### Hunting Decision Flow

```
What input are you testing?
├── ID parameter (user_id, order_id)         → IDOR testing
├── Search/filter/sort field                 → SQLi, NoSQLi probing
├── URL input / webhook / PDF gen            → SSRF testing
├── Text field reflected in page             → XSS (find the filter, then bypass it)
├── File upload                              → SVG XSS, web shell, path traversal
├── Price/quantity/coupon                    → Business logic, race conditions
├── Login / 2FA / password reset             → Auth bypass, brute force
├── Profile update API                       → Mass assignment
├── Template / wiki editor                   → SSTI
├── GraphQL endpoint                         → Introspection, IDOR via node(), injection
├── WebSocket endpoint                       → CSWSH, auth bypass, data leak
├── OAuth/SAML flow                          → Token theft, state bypass
├── LLM/AI feature                           → Prompt injection, IDOR via AI
├── Privacy setting (public/private)         → Is "private" really private?
├── Permission boundary (admin/user/guest)   → Can guest call admin APIs?
└── Nothing obvious                          → Fuzz with ffuf, error-based probing
```

### Error → Blind → OOB Escalation

For each parameter:
1. **Error-based first:** Send `'`, `"`, `{{7*7}}`, `${7*7}` — watch for 500 errors, stack traces
2. **Time-based:** `SLEEP(10)`, `; sleep 10;` — watch response time
3. **OOB:** `curl attacker.com`, interactsh — watch for DNS callback
4. **Boolean:** `AND 1=1` vs `AND 1=0` — watch content-length diff

### Vulnerability Classes — Full Coverage Matrix

#### Injection

| Class | Key Tests | Tools |
|---|---|---|
| **SQL Injection** | Error-based (`'`), time-based (`SLEEP`), UNION, stacked queries | sqlmap, ghauri |
| **NoSQL Injection** | `{"$gt":""}`, `{"$ne":""}`, `[$regex]` in JSON/query params | Manual + Burp |
| **XSS (Reflected)** | Find the filter first, then bypass: encoding, case, alternative tags | dalfox, kxss |
| **XSS (Stored)** | Inject in profile/comments/messages, check rendering contexts | Manual |
| **XSS (DOM)** | `postMessage`, `innerHTML`, `eval()`, `location.hash` sinks | Manual + DevTools |
| **SSTI** | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}` per engine | tplmap |
| **XXE** | DTD entity in XML input, file:// protocol, OOB exfil | Manual |
| **Command Injection** | `; id`, `\| id`, `` `id` ``, `$(id)` in params | commix |
| **LDAP Injection** | `*`, `)(cn=*))`, `\00` in login/search fields | Manual |
| **Header Injection** | `\r\n` in headers, Host header manipulation | Manual |

#### Authentication & Authorization

| Class | Key Tests | Tools |
|---|---|---|
| **IDOR** | Swap IDs between accounts A and B on GET/PUT/DELETE | Manual + ffuf |
| **Auth Bypass** | Direct URL access, method override, verb tampering | Manual |
| **Broken Access Control** | Vertical (user→admin), horizontal (userA→userB) | Manual |
| **OAuth Flaws** | Missing state, redirect_uri manipulation, PKCE bypass | Manual |
| **SAML Attacks** | Signature wrapping, assertion replay, comment injection | Manual |
| **JWT Attacks** | alg:none, key confusion, kid injection, weak secret | jwt_tool |
| **MFA Bypass** | Direct dashboard access, response manipulation, brute OTP | Manual |
| **Session Fixation** | Pre-auth cookie reuse after login | curl (two-session test) |
| **Session Persistence** | Token survives logout / password change | curl (two-session test) |
| **Brute Force** | Login, OTP, password reset token enumeration | ffuf, hydra |
| **Account Takeover** | Email change without re-auth, password reset chain | Manual |

#### API & Application Logic

| Class | Key Tests | Tools |
|---|---|---|
| **GraphQL** | Introspection, field-level IDOR, batch query DoS, injection | Manual |
| **API Misconfig** | Mass assignment, verbose errors, rate limit bypass | Manual |
| **Shadow/Zombie APIs** | Version diffing (/v1/ vs /v2/), swagger spec comparison | Manual |
| **Business Logic** | Price tampering, step-skip, negative quantity, coupon race | Manual |
| **Race Conditions** | Parallel requests (single-packet HTTP/2), limit overrun | Turbo Intruder, curl |
| **WebSocket** | CSWSH, missing auth, injection via frames, external connect | Manual |
| **gRPC** | Reflection enabled, auth bypass, field tampering | grpcurl |
| **File Upload** | Extension bypass, magic bytes, SVG XSS, path traversal | Manual |
| **CORS Misconfig** | Origin reflection, null origin, wildcard with credentials | Manual |
| **Clickjacking** | Missing X-Frame-Options + sensitive action on page | Manual |

#### Infrastructure & Network

| Class | Key Tests | Tools |
|---|---|---|
| **SSRF** | Internal IP (169.254.169.254), DNS rebinding, redirect bypass | interactsh |
| **LFI/Path Traversal** | `../../../etc/passwd`, null byte, encoding bypass | Manual |
| **HTTP Smuggling** | CL.TE, TE.CL, TE.TE variants | smuggler.py |
| **Cache Poisoning** | Unkeyed headers/params reflected in cached response | Manual |
| **Subdomain Takeover** | Dangling CNAME → unclaimed service | subzy |
| **Cloud Misconfig** | Public S3/GCS, exposed metadata, IAM escalation | s3scanner, aws cli |
| **TLS/DNS Issues** | Missing HSTS, weak ciphers, SPF/DMARC gaps, zone transfer | dig, testssl.sh |
| **Open Redirect** | Redirect param → OAuth code theft → ATO chain | Manual |

#### Emerging / Specialized

| Class | Key Tests | Tools |
|---|---|---|
| **LLM/AI Injection** | Prompt injection, IDOR via chatbot, markdown exfil | Manual |
| **Deserialization** | Java (rO0AB), .NET (VIEWSTATE), PHP (O:), Python (pickle) | ysoserial |
| **CSRF** | Missing token, blank token accepted, SameSite bypass | Manual |
| **Host Header** | Password reset poisoning, cache poisoning, routing bypass | Manual |
| **Source Leak** | .git exposure, .env, source maps, debug endpoints | Manual |

### Two Approach Routes

Choose per-session:

- **Route A (Feature-based, zseano style):** "This feature is complex" → test every input,
  find the filter, bypass it → bug
- **Route B (Vuln-based, scanner style):** "I want IDOR" → find endpoints with IDs → test
  access control across accounts

**Best results:** Alternate between both. Use Route A during Phase 1 (manual feel),
Route B during Phase 2 (automated expansion).

### 20-Minute Rotation Rule

Every 20 minutes ask: **"Am I making progress?"**
- Yes → Continue
- No → Rotate: endpoint → subdomain → vuln class → target
- 45+ min stuck on one parameter → STOP. Rabbit hole. Move on.

### Anti-Patterns (stop doing these)

- **Program hopping:** Stick with one target minimum 2 weeks / 30 hours. zseano spends
  MONTHS on a single program and finds 100+ bugs on the same 4 targets.
- **Tool-only hunting:** "I simply used their site as intended" — zseano. Tools find duplicates.
  Manual testing finds unique bugs that pay more.
- **Skipping the first pass:** Running subfinder before you've even logged into the app
  is backwards. Understand the app first, then expand.
- **No notes:** If you're not writing notes, you're wasting future sessions. Every parameter,
  every filter, every weird behavior — write it down.
- **No goal:** "Just looking around" = wasted time. Always define what you're testing for.
- **Rabbit hole:** Max 45 min per parameter. Set a timer.
- **Testing once:** You can never find everything on your first look. Go through it again.

---

## Phase 6 — Chain Building

After confirming a standalone finding, check for chains that escalate severity.

### A→B Signal Table

| Found A | Immediately Check B | Also Check C |
|---|---|---|
| IDOR on GET `/api/user/X/orders` | IDOR on PUT/DELETE same path | All sibling endpoints |
| IDOR on `/v2/` endpoint | Same IDOR on `/v1/` (missing fix) | Mobile API |
| Stored XSS in user input | Does admin view this? (priv esc) | Email/PDF rendering |
| SSRF with DNS callback | Internal services (169.254.169.254) | SSRF via open redirect |
| SQLi on one parameter | Every param in same endpoint | Sibling endpoints |
| File upload — PNG allowed | Try SVG (XSS), HTML, PHP (RCE) | Double extension |
| OAuth missing PKCE | CSRF on OAuth flow? | Token reuse? |
| Open redirect confirmed | OAuth code theft → ATO | Phishing chain |
| GraphQL introspection | Auth bypass on mutations | IDOR via node(id) |
| Race condition on coupons | Race on credits/wallet | Race on rate limits |
| Missing rate limit on OTP | Brute force OTP directly | Brute password reset tokens |
| Leaked API key in JS | Call API as that key | Other keys in same JS file |
| CSRF token accepts blank | Test on EVERY feature (site-wide?) | Iframe + force resubmit |
| Bug patched on endpoint A | Same bug on endpoints B, C, D | They fix reports, not root causes |
| WebSocket no origin check | Connect from external domain | Leak user data via WS |

### High-Value Chain Patterns

**Chain 1: Open Redirect → OAuth Code Theft → ATO (zseano's signature)**
Redirect param → find multiple open redirects via dorking → set as OAuth redirect_uri →
victim authorizes → code sent to attacker → exchange for token → ATO (Critical)
*Key insight: one open redirect patched? Find another. 30+ can exist on a single target.*

**Chain 2: XSS → CSRF → Admin Action**
Stored XSS → admin views it → auto-submit CSRF form → privilege escalation (Critical)

**Chain 3: SSRF → Cloud Metadata → IAM Credentials**
SSRF DNS callback → reach 169.254.169.254 → extract IAM creds → cloud access (Critical)

**Chain 4: IDOR Email Change → Password Reset → ATO**
IDOR on email-change endpoint → change victim email to attacker's → password reset →
full ATO (Critical)

**Chain 5: S3 → JS Bundle → Secret → OAuth**
S3 listing → enumerate JS bundles → grep OAuth client creds → auth code
exchange without PKCE → ATO (Critical)

**Chain 6: CSRF Blank Token + Iframe → Site-Wide State Changes**
CSRF token accepts blank value → error page reflects intended change → no X-Frame-Options →
iframe the error page → force user to resubmit with changes applied (Critical)

### Chain Time-Box Rules

```
If B NOT confirmed in 20 minutes → submit A, move on
If A + B + C confirmed → STOP. Submit all three. Don't look for D.
If B requires precondition you can't test → note in A's report, move on
```

---

## Phase 7 — Validation & Quality Gates

Before writing any report, validate every finding.

### 7-Question Gate

Answer each. ONE wrong answer = KILL the finding.

| # | Question | Kill if... |
|---|----------|------------|
| Q1 | Can I demonstrate this step-by-step RIGHT NOW? | "Need to look at code more" |
| Q2 | Is the impact accepted by this program? | Bug class is excluded in scope |
| Q3 | Is the vulnerable asset in scope? | Staging/dev/third-party |
| Q4 | Does it need admin or privileged access? | "Admin can do X" (expected behavior) |
| Q5 | Is this known or documented behavior? | Disclosed reports, changelog, API docs |
| Q6 | Can you prove impact beyond "technically possible"? | No actual data/action in PoC |
| Q7 | Is this on the never-submit list? | Missing headers alone, self-XSS, SSRF DNS-only |

### 4 Pre-Submission Gates

**Gate 0 (30 sec):** Confirmed with real HTTP requests? In scope? Reproducible? Evidence captured?

**Gate 1 — Impact (2 min):** What does attacker walk away with? Real victim exists?
No unlikely preconditions?

**Gate 2 — Dedup (5 min):** Searched disclosed reports? Not in changelog as known issue?

**Gate 3 — Report quality (10 min):** Title follows formula? HTTP request is copy-pasteable?
CVSS calculated?

### Discipline Rules (non-negotiable)

**Marker Discipline:** Use random 8+ char markers, never `test`, `evil`, `payload`, or
common words. Check baseline response for natural occurrence before claiming reflection.

**Body-Diff Rule:** A bypass claim requires response body differential, not just status
code. `200 OK` with byte-identical body to baseline = NOT a bypass.

**Statistical-Sample Rule:** For timing-based claims (user enum, blind SQLi): minimum
n≥10 interleaved trials per group.

**Multi-Tool Reproduction (Critical/High):** Reproduce via at least two independent tools
before labeling Critical or High.

---

## Phase 8 — Reporting

### Report Formula

```
Title:   [Bug Class] in [Endpoint] allows [actor] to [impact]
Summary: Impact-first. Sentence 1 = what attacker CAN do. Never "could potentially."
Steps:   Exact HTTP requests, copy-pasteable
Impact:  Quantified — how many users, what data type, $ amount
CVSS:    3.1 score + vector string
Fix:     1-2 concrete sentences
```

### Platform-Specific Formats

| Platform | Key Requirements |
|---|---|
| HackerOne | Markdown sections, CVSS 3.1, two test accounts, <600 words |
| Bugcrowd | VRT category, Expected vs Actual, severity justification |
| Intigriti | CVSS prominent, business impact focused |
| Immunefi (Web3) | Solidity root cause, Foundry PoC, $ impact quantified |
| Client WAPT | Executive summary + technical findings + remediation timeline |

### Report Checklist

```
[ ] Title follows [Class] in [Endpoint] allows [actor] to [impact]
[ ] First sentence states exact impact (not "could potentially")
[ ] HTTP request is copy-pasteable
[ ] Response showing impact included
[ ] Two accounts used (not self-testing)
[ ] CVSS calculated and included
[ ] Fix: 1-2 sentences
[ ] Under 600 words (bug bounty) or per template (WAPT)
[ ] Severity matches actual impact — no overclaiming
```

---

## Phase 9 — Rinse & Repeat (Continuous Hunting)

This is where compounding returns happen. After Phase 1–8 on a target, you have
a complete mental model, extensive notes, custom wordlists, and a deep understanding
of the developer's security patterns.

### Automate What You Can

```
[ ] Subdomain monitoring — daily scan for new subdomains (subfinder + notify)
[ ] JS file monitoring — daily check for changes in JS files (new code = new features = new bugs)
[ ] Directory/file scanning — continuous check for new endpoints
[ ] GitHub monitoring — watch for new commits, leaked secrets
[ ] Certificate transparency — new HTTPS certs = new subdomains
[ ] Program updates — subscribe to policy updates (new scope = fresh attack surface)
```

### What to Do on Return Sessions

```
1. Read your notes from last session
2. Check: has anything changed since last time?
   - New subdomains?
   - New features launched?
   - Bugs you reported — how were they patched? Can you bypass the patch?
3. Apply your custom wordlists to new subdomains
4. Test new features immediately (new code = less testing = more bugs)
5. Revisit endpoints where you found filters — try new bypass techniques
6. Run your monitoring scripts — what changed?
```

### Long-Term Strategy

```
Target commitment: Spend MONTHS on one target, not days.
  → zseano found 100+ bugs on the same 4 programs by sticking to his methodology.

Multi-program rotation: Once you have deep knowledge of 4-6 programs, you can
  rotate between them and always have something to test.
  → Bigger companies = more frequent changes = more bugs over time.

Knowledge compounds: Every session builds on the previous one.
  → Your notes, wordlists, and understanding of the developer's patterns get better.
  → You'll find bugs faster on session 10 than session 1.

Watch for patches: When they fix your bug, study the patch.
  → Did they fix the root cause or just the specific endpoint?
  → Can you bypass the new protection?
  → Did the patch introduce a new vulnerability?
```

### I'm Stuck — Navigation Table

| I'm stuck because... | Go to... |
|---|---|
| Can't find any subdomains | Phase 2: Google dorking, WaybackMachine, cert transparency |
| Found subdomain but don't know what to test | Phase 1: Browse it like a user first |
| Testing but nothing works | Phase 5: Switch vuln class (20-min rotation) |
| Found a bug but impact is low | Phase 6: Chain building |
| WAF/CSP/403 blocking my payload | Phase 1.3: Filter bypass methodology |
| New API endpoint discovered during testing | Phase 3: Map it, then Phase 5 |
| Found one bug | A→B signal: same dev made more mistakes. Hunt 20 min for siblings. |
| All P1 surfaces exhausted | Phase 2.14: Second pass — go through everything again |
| Been on this target for weeks, nothing new | Phase 9: Check for changes, new features, patches |
| Burned out on this target | Rotate to another target, come back in a week with fresh eyes |

---

## Phase 10 — ARTEX Analysis & Iteration

### After ARTEX Tasks Complete

```bash
./artex.sh analyze <target>

# Coverage shows:
#   - Which vuln classes were tested
#   - Gaps in coverage
#   - Findings with severity
#   - Recommendations for next round
```

### Iteration Decision

| Signal | Action |
|---|---|
| Coverage gap in a vuln class | Create targeted ARTEX task |
| New endpoints discovered | Return to Phase 3 (map them) |
| Partial finding needs chain | Phase 6 (chain building) |
| Fix deployed for a finding | Re-test for bypass (patches often incomplete) |
| All P1 surfaces exhausted | Move to P2 surfaces or Phase 9 (continuous monitoring) |

### Session End Checklist

```
[ ] All findings validated through 7-Question Gate
[ ] Reports written for all validated findings
[ ] Notes updated with everything discovered this session
[ ] Custom wordlists updated with new parameters/endpoints
[ ] Coverage matrix documented (what was tested, what wasn't)
[ ] "Weird but not exploitable" behaviors logged (future gadgets)
[ ] Failed attempts documented (don't re-test same techniques)
[ ] ARTEX tasks archived with results
[ ] Monitoring scripts running for continuous coverage
```

---

## Appendix A — HuntLoop CLI Quick Reference

```bash
./artex.sh init <target>              # Initialize target workspace
./artex.sh recon <target>             # Run full recon pipeline
./artex.sh tools                      # List tool status
./artex.sh tools install              # Auto-install missing tools
./artex.sh scan <target> --tool=X     # Run specific tool
./artex.sh plan <target> --show       # Show planned tasks
./artex.sh deploy <target>            # Deploy to ARTEX
./artex.sh deploy <target> --task=N   # Deploy specific task
./artex.sh monitor <target>           # Watch task progress
./artex.sh status <target>            # Quick status check
./artex.sh analyze <target>           # Post-task analysis
./artex.sh loop <target>              # Full autonomous loop
```

## Appendix B — Skill Routing by Tech Stack

```
Next.js       →  Middleware bypass, SSRF via getServerSideProps, source maps
Laravel       →  Debug mode (.env leak), Ignition RCE, mass assignment
Spring Boot   →  Actuator endpoints, SpEL injection, Eureka SSRF
ASP.NET       →  ViewState deserialization, debug mode, NTLM info leak
Node.js       →  Prototype pollution, SSRF, path traversal
React SPA     →  DOM XSS, postMessage, client-side auth bypass
GraphQL       →  Introspection, batch queries, field-level IDOR, injection
WordPress     →  Plugin CVEs, xmlrpc.php, wp-json API, file upload
SharePoint    →  Authentication.asmx, _vti_bin, NTLM relay
Kubernetes    →  Exposed dashboard, kubelet API, etcd, service account tokens
```

## Appendix C — Copilot Prompts for Each Phase

**Phase 1 — Manual Feel:**
"I'm testing [target] for the first time. Help me browse the main features,
identify input fields, find filters, and note interesting behaviors. Focus on
registration, login, profile, developer tools, and the main feature."

**Phase 2 — Expand Surface:**
"Run full recon on [target]. Enumerate subdomains, dork Google, check WaybackMachine,
crawl URLs, classify by bug class, run nuclei, and check for source leaks."

**Phase 3 — Mapping:**
"Fingerprint [target]'s tech stack and map the attack surface. Download JS files,
find hidden endpoints, identify auth model, and note anomalies."

**Phase 4 — ARTEX Tasks:**
"Based on my manual findings and recon, create ARTEX tasks for [target]. Prioritize
based on filters I found and attack surface analysis."

**Phase 5 — Manual Hunting:**
"I want to test [endpoint] for [vuln class]. Walk me through the testing
methodology step by step. I found a filter that blocks [X] — help me bypass it."

**Phase 6 — Chain Building:**
"I found [bug A] at [endpoint]. What B candidates should I check? Walk me through
the A→B signal table and test each chain opportunity."

**Phase 7 — Validation:**
"Run the 7-Question Gate on this finding: [describe]. Should I report it or kill it?"

**Phase 8 — Reporting:**
"Write a [platform] report for this finding. Format: [Bug Class] in [Endpoint]
allows [actor] to [impact]. Include CVSS 3.1, exact HTTP requests, and fix."

**Phase 9 — Continuous:**
"I'm returning to [target] after [X days]. Check my notes, run monitoring checks,
and identify what changed since my last session."

## Appendix D — Zseano's Key Principles (Quick Reference)

```
1. Test features in front of you first, scan later.
2. Where there's a filter, there's usually a bypass.
3. Reverse-engineer the developer's thinking — same dev, same mistakes.
4. Write notes constantly — parameters, filters, weird behaviors.
5. Build custom wordlists from what you discover.
6. Mobile and desktop are different apps — test both.
7. Old code = old bugs. WaybackMachine is your friend.
8. You can never find everything on your first look. Go through it again.
9. Use patch information to understand how developers think.
10. Spend months on one program, not days. Knowledge compounds.
11. Dork creatively — Google is one of the best spiders in the world.
12. Test GET AND POST — a param may be vuln in one but not the other.
13. Monitor JS files daily — new code appears before features go live.
14. When you see multiple permission levels, your eyes should light up.
15. Don't learn to hack, hack to learn.
```
