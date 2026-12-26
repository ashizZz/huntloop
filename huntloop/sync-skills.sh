#!/usr/bin/env bash
# sync-skills.sh — Register all BB-Skills as Claude Code slash commands
# Idempotent: safe to re-run. Skips already-registered skills.
set -euo pipefail

SKILLS_SRC="/home/ashiz/claude/BB-Skills/skills"
SKILLS_DST="/home/ashiz/.claude/skills"

total=0
already=0
newly=0
skipped=0

for skill_dir in "$SKILLS_SRC"/*/; do
  [ -f "$skill_dir/SKILL.md" ] || continue
  total=$((total + 1))

  skill_name=$(basename "$skill_dir")

  # Check if already registered under original name or hunt-prefixed name
  if [ -d "$SKILLS_DST/$skill_name" ] || [ -d "$SKILLS_DST/hunt-$skill_name" ]; then
    already=$((already + 1))
    continue
  fi

  # Read the original frontmatter name and description
  orig_name=$(sed -n 's/^name: *//p' "$skill_dir/SKILL.md" | head -1 | tr -d '"')
  orig_desc=$(sed -n 's/^description: *//p' "$skill_dir/SKILL.md" | head -1 | tr -d '"')

  if [ -z "$orig_name" ]; then
    orig_name="$skill_name"
  fi
  if [ -z "$orig_desc" ]; then
    orig_desc="Security testing skill: $skill_name"
  fi

  # Registration name: use hunt- prefix for vuln/technique skills,
  # keep original name for methodology/recon/tooling skills
  reg_name="$skill_name"

  # Create the registration directory
  mkdir -p "$SKILLS_DST/$reg_name"

  # Create SKILL.md with updated frontmatter pointing to source
  {
    echo "---"
    echo "name: $reg_name"
    echo "description: $orig_desc"
    echo "source: BB-Skills/$skill_name"
    echo "---"
    echo ""
    # Append body (everything after the closing ---)
    sed '1,/^---$/d' "$skill_dir/SKILL.md" | sed '1,/^---$/d'
  } > "$SKILLS_DST/$reg_name/SKILL.md"

  newly=$((newly + 1))
done

echo "=== BB-Skills Sync Complete ==="
echo "Total BB-Skills:    $total"
echo "Already registered: $already"
echo "Newly registered:   $newly"
echo "Skipped (no SKILL): $skipped"
echo "Now available:      $((already + newly))"
