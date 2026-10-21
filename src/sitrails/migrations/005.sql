CREATE TABLE threat_scan (
    id INTEGER PRIMARY KEY CHECK(id=1),
    last_seq INTEGER NOT NULL DEFAULT 0,
    checked INTEGER NOT NULL DEFAULT 0,
    tool_events INTEGER NOT NULL DEFAULT 0,
    evaluated INTEGER NOT NULL DEFAULT 0,
    unavailable INTEGER NOT NULL DEFAULT 0
);
INSERT INTO threat_scan(id) VALUES (1);
CREATE TABLE threat_alerts (
    alert_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    trail_id TEXT NOT NULL REFERENCES trails(trail_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','acknowledged','resolved')),
    UNIQUE(event_id,rule_id,rule_version)
);
CREATE INDEX threat_alerts_time ON threat_alerts(timestamp DESC,alert_id);
CREATE TABLE threat_suppressions (
    trail_id TEXT NOT NULL REFERENCES trails(trail_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    PRIMARY KEY(trail_id,rule_id)
);