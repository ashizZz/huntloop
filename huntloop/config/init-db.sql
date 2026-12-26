-- HuntLoop v2 — Database Schema
-- Replaces EC2 PostgreSQL dependency with local Docker instance

CREATE TABLE IF NOT EXISTS engagements (
    id              SERIAL PRIMARY KEY,
    target_name     TEXT NOT NULL UNIQUE,
    mode            TEXT NOT NULL CHECK (mode IN ('bugbounty', 'redteam', 'wapt')),
    config          JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'complete')),
    created_at      TIMESTAMPTZ DEFAULT NOW(),
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tasks (
    id              SERIAL PRIMARY KEY,
    engagement_id   INTEGER REFERENCES engagements(id),
    task_type       TEXT NOT NULL,
    goal            TEXT NOT NULL,
    skills          TEXT[] DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed', 'skipped')),
    round           INTEGER DEFAULT 1,
    result          JSONB DEFAULT '{}',
    created_at      TIMESTAMPTZ DEFAULT NOW(),
    completed_at    TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS findings (
    id              SERIAL PRIMARY KEY,
    engagement_id   INTEGER REFERENCES engagements(id),
    task_id         INTEGER REFERENCES tasks(id),
    name            TEXT NOT NULL,
    vulnclass       TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    endpoint        TEXT,
    impact          TEXT,
    reproduction    TEXT,
    poe_level       TEXT DEFAULT 'none' CHECK (poe_level IN ('none', 'automated', 'manual', 'verified')),
    evidence_path   TEXT,
    triage_verdict  TEXT CHECK (triage_verdict IN ('PASS', 'REJECTED', 'NEEDS-EVIDENCE')),
    triage_reasons  JSONB DEFAULT '[]',
    chain_id        INTEGER,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS coverage (
    id              SERIAL PRIMARY KEY,
    engagement_id   INTEGER REFERENCES engagements(id),
    endpoint        TEXT NOT NULL,
    vulnclass       TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('untested', 'confirmed', 'dead', 'partial', 'skipped')),
    evidence        TEXT,
    notes           TEXT DEFAULT '',
    recorded_at     TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(engagement_id, endpoint, vulnclass)
);

CREATE TABLE IF NOT EXISTS chains (
    id              SERIAL PRIMARY KEY,
    engagement_id   INTEGER REFERENCES engagements(id),
    name            TEXT NOT NULL,
    pattern         TEXT NOT NULL,
    finding_ids     INTEGER[] DEFAULT '{}',
    severity        TEXT NOT NULL,
    description     TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS recon_data (
    id              SERIAL PRIMARY KEY,
    engagement_id   INTEGER REFERENCES engagements(id),
    data_type       TEXT NOT NULL,
    data            JSONB NOT NULL DEFAULT '{}',
    source          TEXT,
    collected_at    TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX idx_tasks_engagement ON tasks(engagement_id);
CREATE INDEX idx_tasks_status ON tasks(status);
CREATE INDEX idx_findings_engagement ON findings(engagement_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_triage ON findings(triage_verdict);
CREATE INDEX idx_coverage_engagement ON coverage(engagement_id);
CREATE INDEX idx_coverage_verdict ON coverage(verdict);
