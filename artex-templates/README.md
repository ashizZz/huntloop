# ARTEX Universal Task Templates

Reusable templates for creating ARTEX pentest tasks against any target.
Built from 107+ findings on production engagements.

## Quick Start

```bash
# 1. Copy and edit the target config
cp target-config.env.example target-config.env
vim target-config.env

# 2. Create a task (reads target-config.env automatically)
./create-task.sh auth "Auth Deep Dive"
./create-task.sh full "Comprehensive VAPT"
./create-task.sh idor "IDOR Hunt"

# 3. For custom goals, write your phases to custom-goal.txt then:
./create-task.sh custom "My Custom Task"
```

## Files

```
artex-templates/
├── README.md                        ← You are here
├── target-config.env.example        ← Target config template (copy per target)
├── create-task.sh                   ← Universal task creator (one command)
├── skill-matrix.md                  ← Which skills for which tech stack
├── attack-patterns.md               ← 10 proven attack patterns
├── goal-templates/                  ← Pre-built goal prompts
│   ├── header.txt                   ← Common header (auto-assembled)
│   ├── auth.txt                     ← Auth bypass & session (8 phases)
│   ├── idor.txt                     ← IDOR & authorization (8 phases)
│   ├── injection.txt                ← SQLi/XSS/SSTI/XXE/RCE (8 phases)
│   ├── lfi.txt                      ← File traversal/upload/SSRF (8 phases)
│   ├── money.txt                    ← Financial & business logic (8 phases)
│   ├── recon.txt                    ← Recon & surface mapping (8 phases)
│   ├── api.txt                      ← API misconfig & GraphQL (8 phases)
│   └── full.txt                     ← Comprehensive VAPT (10 phases)
└── sql-templates/
    └── task.sql                     ← Raw SQL with placeholders
```

## Task Types

| Type | Phases | Best For |
|------|--------|----------|
| `auth` | 8 | Auth bypass, session management, token attacks, JWT/PASETO |
| `idor` | 8 | Broken object-level authorization, cross-account access |
| `injection` | 8 | SQLi, XSS, SSTI, XXE, command injection |
| `lfi` | 8 | Path traversal, file upload, SSRF via file ops |
| `money` | 8 | Financial logic, race conditions, payment tampering |
| `recon` | 8 | Attack surface expansion, subdomain, API/spec discovery |
| `api` | 8 | API misconfig, mass assignment, CORS, rate limiting, GraphQL |
| `full` | 10 | Comprehensive multi-category assessment |
| `custom` | ? | Your own goal (reads custom-goal.txt) |

## Workflow

1. **Configure target** — Fill out `target-config.env` with domains, credentials, tech stack
2. **Pick task type** — Use skill-matrix.md to match your target's tech stack to the right type
3. **Create task** — Run `./create-task.sh <type> <name>`
4. **Monitor** — Check ARTEX UI for findings
5. **Iterate** — Create more focused tasks based on initial findings

## Skill Selection

See `skill-matrix.md` for the full matrix. Quick reference:

| Tech Stack | Top Skills |
|------------|------------|
| Spring Boot | hunt-springboot, hunt-auth-bypass, hunt-api-misconfig, hunt-session |
| Django/DRF | hunt-auth-bypass, hunt-idor, hunt-api-misconfig, hunt-sqli, hunt-ssti |
| Laravel | hunt-laravel, hunt-auth-bypass, hunt-sqli, hunt-idor, hunt-deserialization |
| Express/Node | hunt-nodejs, hunt-auth-bypass, hunt-nosqli, hunt-idor, hunt-ssti |
| Next.js | hunt-nextjs, hunt-auth-bypass, hunt-ssrf, hunt-idor, hunt-source-leak |
| ASP.NET | hunt-aspnet, hunt-auth-bypass, hunt-deserialization, hunt-sqli, hunt-xxe |
| FastAPI | hunt-api-misconfig, hunt-auth-bypass, hunt-idor, hunt-sqli, hunt-ssrf |

## Attack Patterns

See `attack-patterns.md` for the full 10 patterns. These are generalized from real engagement findings:

1. Cross-route auth inconsistency
2. IDOR via identifier swap
3. Token lifecycle exploitation
4. Path traversal / file access
5. Pre-authentication surface mining
6. Race condition on critical operations
7. API specification exploitation
8. Header-based identity manipulation
9. Version / shadow API discovery
10. Spring/Java-specific attacks

## SQL Direct Usage

If you prefer SQL over the script, see `sql-templates/task.sql`. Critical gotchas:

| Issue | Fix |
|-------|-----|
| Task not visible in UI | Set `target_gate_opt_out=true` AND `turbo=true` |
| INSERT fails with NULL | Always include `description` field |
| FK constraint error | Create exploration entry FIRST |
| Shell escaping breaks | Use `pg_read_file()` instead of inline goal text |
| Wrong category | Use `category_id=1` (VAPT) |
