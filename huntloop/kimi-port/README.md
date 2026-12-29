# HuntLoop → Kimi Work Port

## What This Is

A portable version of the HuntLoop VAPT pipeline that runs on [Kimi Work](https://www.kimi.com/resources/kimi-work-introduction) (Moonshot AI's desktop agent) instead of Claude Code.

## Key Differences from Claude Code Version

| Feature | Claude Code | Kimi Work |
|---|---|---|
| Skill loading | `Skill(skill="hunt-xss")` tool call | `cat ~/claude/BB-Skills/skills/hunt-xss/SKILL.md` (read from disk) |
| System prompt | Auto-loaded via `/huntloop` slash command | Paste SYSTEM_PROMPT.md into project instructions |
| Shell access | Bash tool | Native shell execution |
| File access | Read/Write/Edit tools | Native file read/write |
| State management | ARTEX CLI (same) | ARTEX CLI (same) |
| MCP support | Native | Via Kimi plugins/MCP |

## Setup

### Prerequisites
- Kimi Work desktop app (Mac or Windows)
- All the same security tools installed (`httpx`, `subfinder`, `nuclei`, etc.)
- mitmproxy or Caido running on port 8788
- The full BB-Skills directory on your local machine

### Steps

1. **Run the checker:**
   ```bash
   bash ~/claude/BB-Skills/huntloop/kimi-port/kimi-setup.sh
   ```

2. **Open Kimi Work** and create a new Project

3. **Attach the BB-Skills folder:**
   - Click "Add Folder" → select `~/claude/BB-Skills/`
   - Set permissions to **Full access**

4. **Load the system prompt:**
   - Option A: Paste the contents of `SYSTEM_PROMPT.md` into the project instructions field
   - Option B: In your first message, say:
     ```
     Read ~/claude/BB-Skills/huntloop/kimi-port/SYSTEM_PROMPT.md and follow it as your operating instructions.
     ```

5. **Start an engagement:**
   ```
   /huntloop f1soft
   ```

## File Structure

```
kimi-port/
├── README.md           ← You are here
├── SYSTEM_PROMPT.md    ← Main system prompt for Kimi (paste into project)
└── kimi-setup.sh       ← Environment checker + setup instructions
```

## How Skills Work in Kimi

In Claude Code, skills are loaded via the `Skill()` tool which injects methodology into context. In Kimi Work, the equivalent is reading the skill file from disk:

```
# Claude Code way:
Skill(skill="hunt-xss")

# Kimi Work way:
cat ~/claude/BB-Skills/skills/hunt-xss/SKILL.md
```

The SYSTEM_PROMPT.md instructs Kimi to do this automatically — read the right skill file before testing each vulnerability class.

## Limitations

- **No automatic skill injection** — Kimi must read files explicitly (the prompt handles this)
- **Context window** — Kimi's context may be smaller; large skills may need to be read in chunks
- **No task tracking** — Claude Code's TaskCreate/TaskUpdate aren't available; use ARTEX state instead
- **MCP integration** — If you use MCP servers (HexBrain, etc.), configure them as Kimi plugins

## Updating

When you update skills or ARTEX in the Claude Code version, the Kimi version picks up changes automatically since it reads from the same files on disk. Only `SYSTEM_PROMPT.md` needs manual updating if the pipeline structure changes.
