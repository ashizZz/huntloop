-- =============================================================================
-- ARTEX Universal Task Creation SQL Template
-- =============================================================================
-- USAGE:
--   1. Replace all {{PLACEHOLDER}} values
--   2. Write goal text to a file and copy to postgres container
--   3. Execute each section in order
--
-- PREREQUISITES:
--   - Goal file already copied to postgres container at /tmp/{{GOAL_FILENAME}}
--   - sg docker -c 'docker exec artex-postgres-1 psql -U artex -d artex'
-- =============================================================================

-- STEP 1: Create exploration entry (required FK for tasks table)
INSERT INTO explorations (description, goal, status, round_no)
VALUES (
  '{{TASK_DESCRIPTION}}',
  pg_read_file('/tmp/{{GOAL_FILENAME}}'),
  'open',
  0
)
RETURNING id;
-- ^^^ CAPTURE THIS ID as {{EXPLORATION_ID}}

-- STEP 2: Create the task
INSERT INTO tasks (
  exploration_id,
  category_id,
  goal,
  description,
  target_gate_opt_out,
  turbo
)
VALUES (
  {{EXPLORATION_ID}},
  1,  -- category_id=1 is "VAPT"
  pg_read_file('/tmp/{{GOAL_FILENAME}}'),
  '{{TASK_DESCRIPTION}}',
  true,   -- REQUIRED for UI visibility
  true    -- REQUIRED for UI visibility
)
RETURNING id;
-- ^^^ CAPTURE THIS ID as {{TASK_ID}}

-- STEP 3: Add scope (one INSERT per domain)
INSERT INTO task_scope (task_id, kind, domain, approved_by_operator)
VALUES
  ({{TASK_ID}}, 'subdomain', '{{DOMAIN_1}}', true);
-- Add more domains as needed:
-- INSERT INTO task_scope (task_id, kind, domain, approved_by_operator)
-- VALUES ({{TASK_ID}}, 'subdomain', '{{DOMAIN_2}}', true);

-- STEP 4: Add credentials (one INSERT per account)
INSERT INTO task_credentials (task_id, domain, username, password, source, note)
VALUES
  ({{TASK_ID}}, '{{DOMAIN_1}}', '{{ACCOUNT_A_USERNAME}}', '{{ACCOUNT_A_PASSWORD}}', 'user', '{{ACCOUNT_A_NOTE}}');
-- Add more accounts as needed:
-- INSERT INTO task_credentials (task_id, domain, username, password, source, note)
-- VALUES ({{TASK_ID}}, '{{DOMAIN_1}}', '{{ACCOUNT_B_USERNAME}}', '{{ACCOUNT_B_PASSWORD}}', 'user', '{{ACCOUNT_B_NOTE}}');

-- STEP 5: Add intercept rules (one INSERT per domain to allow)
INSERT INTO task_intercept_rules (task_id, enabled, action, kind, pattern)
VALUES
  ({{TASK_ID}}, true, 'allow', 'exact_domain', '{{DOMAIN_1}}');
-- Add more rules as needed:
-- INSERT INTO task_intercept_rules (task_id, enabled, action, kind, pattern)
-- VALUES ({{TASK_ID}}, true, 'allow', 'exact_domain', '{{DOMAIN_2}}');


-- =============================================================================
-- VERIFICATION QUERIES
-- =============================================================================

-- Check task was created and is visible
SELECT id, description, target_gate_opt_out, turbo, status
FROM tasks WHERE id = {{TASK_ID}};

-- Check scope
SELECT * FROM task_scope WHERE task_id = {{TASK_ID}};

-- Check credentials
SELECT task_id, domain, username, source, note
FROM task_credentials WHERE task_id = {{TASK_ID}};

-- Check intercept rules
SELECT * FROM task_intercept_rules WHERE task_id = {{TASK_ID}};


-- =============================================================================
-- TASK MANAGEMENT QUERIES
-- =============================================================================

-- List all tasks with finding counts
SELECT t.id, t.description, t.status,
  (SELECT count(*) FROM findings f WHERE f.task_id = t.id) as finding_count
FROM tasks t ORDER BY t.id DESC;

-- Pause a task
-- UPDATE tasks SET status = 'paused' WHERE id = {{TASK_ID}};

-- Resume a paused task
-- UPDATE tasks SET status = 'created' WHERE id = {{TASK_ID}};

-- Close a task
-- UPDATE tasks SET status = 'closed' WHERE id = {{TASK_ID}};

-- Count findings by severity
SELECT severity, count(*) FROM findings
WHERE task_id = {{TASK_ID}} GROUP BY severity ORDER BY severity;

-- Latest findings
SELECT id, title, severity, created_at
FROM findings WHERE task_id = {{TASK_ID}}
ORDER BY created_at DESC LIMIT 10;

-- =============================================================================
-- CRITICAL GOTCHAS (don't forget these!)
-- =============================================================================
-- 1. target_gate_opt_out = true  → REQUIRED for task to show in ARTEX UI
-- 2. turbo = true                → REQUIRED for task to show in ARTEX UI
-- 3. description NOT NULL        → INSERT will fail without it
-- 4. exploration_id NOT NULL     → Create exploration FIRST, then use its ID
-- 5. category_id = 1             → Must use existing category (1 = "VAPT")
-- 6. Use pg_read_file()          → Avoids shell escaping issues with SQL payloads in goal text
-- 7. approved_by_operator = true → Scope entries must be approved
