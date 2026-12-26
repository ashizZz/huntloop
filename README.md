# HuntLoop

Fully autonomous bug bounty / red team / VAPT engagement framework powered by Claude Code.

HuntLoop combines **168 security testing skills**, an **orchestration engine** (ARTEX), and **Claude AI as the bug hunter brain** — invoked through Claude Code slash commands that run end-to-end: recon, vulnerability hunting, chain building, verification, and reporting.

## How It Works

```
/engage f1soft --mode bugbounty      # Load target, acquire auth, check tools
  → /recon f1soft                    # Discover attack surface
  → /huntloop                        # Full autonomous pipeline (or /sweep for coverage-driven)
    → Loads BB-Skills per vuln class  # 168 methodologies with real-world payloads
    → Pulls HexBrain intelligence     # Live bypass techniques + disclosed reports
    → Tests through recording proxy   # Every request captured as evidence
    → Updates ARTEX coverage ledger   # Tracks endpoint × vulnclass completion
  → /verify                          # 3-layer adversarial verification
  → /report                          # Generate platform-ready reports
```

No manual scripting. You type slash commands, Claude does the hunting.

## Architecture

```
┌────────────────────────────────────────────────────────┐
│                   Claude Code CLI                       │
│         (AI reasoning + tool execution)                 │
├──────────┬──────────┬──────────┬───────────────────────┤
│  Slash   │ BB-Skills│  ARTEX   │  HexBrain API         │
│ Commands │ (168     │ (State   │  (Payloads, bypasses,  │
│ (22 cmds)│  skills) │  engine) │   disclosed reports)   │
├──────────┴──────────┴──────────┴───────────────────────┤
│              Recording Proxy (mitmproxy)                │
│           127.0.0.1:8788 — evidence capture             │
└────────────────────────────────────────────────────────┘
```

### Components

| Component | What it does |
|---|---|
| **Slash Commands** | 22 Claude Code commands (`/engage`, `/huntloop`, `/sweep`, `/verify`, etc.) that orchestrate the pipeline |
| **BB-Skills** | 168 security testing skills — each a `SKILL.md` with methodology, payloads, evidence requirements, HexBrain queries |
| **ARTEX** | Bash CLI for state management: findings, coverage ledger, task queue, engagement lifecycle |
| **Skill Selector** | Routes tasks to skills based on 5 dimensions: task type, backend tech, auth method, WAF, API style |
| **WORKFLOW.md** | 1170-line master playbook based on zseano's Feel → Expand → Repeat methodology |
| **HexBrain API** | External API for real-world payloads, bypass techniques, testing playbooks, disclosed report search |
| **Recording Proxy** | mitmproxy at 127.0.0.1:8788 — captures every HTTP request as evidence |

## Slash Commands

### Core Pipeline

| Command | Purpose |
|---|---|
| `/engage <target>` | Load engagement config, acquire auth, discover API surface, run pre-flight checks |
| `/huntloop` | Full autonomous pipeline — recon → hunt → chain → verify → report |
| `/sweep` | Coverage-driven testing — fills gaps in endpoint × vulnclass matrix |
| `/hunt --vuln-class <class>` | Hunt a specific vulnerability class across all endpoints |
| `/recon <target>` | Discover attack surface (subdomains, endpoints, APIs, JS analysis) |

### Verification & Reporting

| Command | Purpose |
|---|---|
| `/verify` | 3-layer adversarial verification (disproof → severity → dedup) + 7-Question Gate |
| `/report` | Generate platform-ready reports (HackerOne, Bugcrowd, or narrative) |
| `/triage` | Run ARTEX triage gate on findings |
| `/validate` | Quick validation of a single finding |

### Chain Building & Specialized

| Command | Purpose |
|---|---|
| `/chain` | Build exploit chains (A→B escalation, privilege paths) |
| `/access` | Test authentication and authorization flows |
| `/token-scan` | Scan for leaked secrets and tokens |
| `/surface` | Map full attack surface from discovered endpoints |

### Session Management

| Command | Purpose |
|---|---|
| `/pickup <target>` | Resume previous engagement — reconstructs state from ARTEX files |
| `/scope` | Display and validate current scope |
| `/intel` | Pull intelligence about target from HexBrain |
| `/diff` | Compare current state with previous session |

### Utility

| Command | Purpose |
|---|---|
| `/autopilot` | Continuous autonomous hunting loop |
| `/grill-me` | Challenge yourself to find harder bugs |
| `/web3-audit` | Smart contract / Web3 security audit |
| `/remember` | Save engagement notes |
| `/memory-gc` | Clean up stale memory |

## BB-Skills Library (168 Skills)

Each skill is a self-contained `SKILL.md` with:
- Step-by-step methodology (AI-ready procedures)
- Real-world payloads and test cases
- HexBrain API queries for live intelligence
- Evidence requirements per finding
- Severity classification guidelines
- Bypass techniques for WAFs and filters

### Categories

| Category | Skills | Examples |
|---|---|---|
| **Injection** | 20+ | SQLi, XSS, SSTI, SSRF, Command Injection, XXE |
| **Auth & Session** | 15+ | OAuth bypass, JWT attacks, session fixation, MFA bypass |
| **Access Control** | 10+ | IDOR, BOLA, BFLA, privilege escalation |
| **Business Logic** | 10+ | Race conditions, payment logic, transaction integrity |
| **API Security** | 15+ | GraphQL, gRPC, shadow API, API versioning |
| **Recon** | 10+ | Subdomain enum, attack surface mapping, OSINT |
| **Framework-Specific** | 10+ | Spring Boot, Laravel, Next.js, Node.js, ASP.NET |
| **Cloud & Infra** | 8+ | Cloud misconfig, CI/CD, container escape |
| **Verification** | 5+ | Evidence processing, triage validation, pentest verification |
| **Reporting** | 4+ | Report writing, Bugcrowd format, finding evidence |

## ARTEX Commands

```bash
artex.sh init <target>       # Initialize state directory
artex.sh engage <target>     # Load engagement parameters
artex.sh status <target>     # Show engagement status
artex.sh findings <target>   # List all findings
artex.sh coverage <target>   # Show coverage matrix
artex.sh triage <target>     # Run triage gate
artex.sh verify <target>     # Adversarial verification
artex.sh report <target>     # Generate reports
artex.sh phase <target> <n>  # Set current phase
artex.sh loop <target>       # Run continuous loop
artex.sh auto <target>       # Full auto mode
```

## Engagement Modes

| Mode | Triage | Dedup | Chains | Report Style |
|---|---|---|---|---|
| **bugbounty** | 7-Question Gate + adversarial | Root cause grouping | A→B escalation | Platform (HackerOne/Bugcrowd) |
| **redteam** | Severity-only | Disabled (each path separate) | Kill-chain tracking | Narrative (attack timeline) |
| **wapt** | OWASP checklist | Standard | Disabled | Professional WAPT document |

## Verification Pipeline

Every finding passes through:

1. **7-Question Gate** — ONE wrong answer = KILL
2. **4 Pre-Submission Gates** — Scope, impact, dedup, report quality
3. **Discipline Rules** — Marker discipline, body-diff rule, statistical-sample rule
4. **Layer 1: Adversarial Disproof** — Actively try to prove it false
5. **Layer 2: Severity Review** — Floors and caps per vuln class
6. **Layer 3: Self-Dedup** — Root cause grouping + HexBrain disclosure check
7. **ARTEX Triage Gate** — 6-layer evidence validation

Reports are **never auto-submitted** — human approval is mandatory.

## Setup

### Prerequisites

```bash
# Required
curl jq openssl

# Recon tools
subfinder httpx katana nuclei ffuf naabu gau unfurl

# Hunting tools (optional but recommended)
sqlmap dalfox ghauri commix tplmap

# Recording proxy
docker-compose up -d mitmproxy
# OR: mitmdump --listen-port 8788
```

### Configuration

```bash
# 1. Copy config examples
cp huntloop/config/hexbrain.conf.example huntloop/config/hexbrain.conf
cp huntloop/config/artex.conf.example huntloop/config/artex.conf

# 2. Add your HexBrain API key to hexbrain.conf
echo 'HEXBRAIN_API_KEY=sk_your_key_here' > huntloop/config/hexbrain.conf

# 3. Create target config
mkdir -p huntloop/targets/mytarget
cat > huntloop/targets/mytarget/engagement.json << 'EOF'
{
  "target": "app.example.com",
  "scope": ["app.example.com", "api.example.com"],
  "mode": "bugbounty",
  "tech": {"backend": "spring", "auth": "oauth2_pkce", "api": "rest"},
  "accounts": [
    {"username": "user1", "password": "pass1", "role": "admin"}
  ],
  "auth": {"token_url": "https://app.example.com/oauth/token", "client_id": "web"},
  "constraints": {"rate_limit": 5, "proxy": "127.0.0.1:8788"}
}
EOF

# 4. Install skills (symlink to Claude Code's skill directory)
ln -s $(pwd)/skills/* ~/.claude/skills/
```

### Quick Start

```bash
# In Claude Code:
/engage mytarget                     # Initialize engagement
/recon mytarget                      # Discover attack surface
/huntloop                            # Full autonomous pipeline
# OR
/sweep                               # Coverage-driven testing
/verify                              # Verify findings
/report                              # Generate reports
```

## Directory Structure

```
BB-Skills/
├── README.md                        # This file
├── huntloop/
│   ├── WORKFLOW.md                  # Master 10-phase playbook (1170 lines)
│   ├── artex.sh                     # ARTEX CLI orchestrator (446 lines)
│   ├── config/
│   │   ├── hexbrain.conf.example    # HexBrain API config template
│   │   └── artex.conf.example       # ARTEX config template
│   ├── lib/
│   │   └── skill-selector.sh        # 5-dimension skill routing (199 lines)
│   ├── targets/
│   │   └── _template/               # Target config template
│   ├── state/                        # Per-target state (gitignored)
│   ├── phases/                       # Phase-specific scripts
│   └── templates/                    # Report and finding templates
├── skills/                           # 168 security testing skills
│   ├── hunt-sqli/SKILL.md
│   ├── hunt-xss/SKILL.md
│   ├── hunt-idor/SKILL.md
│   └── ... (168 total)
└── artex-templates/                  # ARTEX goal and SQL templates
```

## Safety & Constraints

- **READ-ONLY by default** — no destructive operations unless `allow_intrusive` is explicitly set
- **Rate limited** — 5 requests/second maximum through proxy
- **Scope enforcement** — deterministic, deny-wins, default-deny
- **Reports never auto-submitted** — human reviews and approves every report
- **Evidence required** — no finding without HTTP proof captured through proxy
- **Sensitive files gitignored** — target configs, API keys, state data, SSH keys, PEM certs

## Methodology

Based on **zseano's Feel → Expand → Repeat** cycle, enhanced with:
- AI-driven reasoning for vulnerability detection
- 168 structured skill methodologies
- Automated coverage tracking (endpoint × vulnclass matrix)
- Adversarial verification (3-layer disproof)
- HexBrain real-world intelligence integration

## License

Private repository. Not for distribution.
