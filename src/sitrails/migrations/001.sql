CREATE TABLE trails (
    trail_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    last_activity TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL,
    active_count INTEGER NOT NULL DEFAULT 0 CHECK(active_count >= 0),
    request_count INTEGER NOT NULL DEFAULT 0,
    model TEXT NOT NULL,
    agent TEXT NOT NULL,
    error_count INTEGER NOT NULL DEFAULT 0,
    cancelled_count INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    trail_id TEXT NOT NULL REFERENCES trails(trail_id),
    timestamp TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    envelope TEXT NOT NULL CHECK(json_valid(envelope)),
    search_text TEXT NOT NULL
);
CREATE INDEX events_trail ON events(trail_id, seq);
CREATE INDEX events_time ON events(timestamp);
CREATE TABLE relationships (
    relationship_id TEXT PRIMARY KEY,
    source_event_id TEXT NOT NULL REFERENCES events(event_id),
    target_event_id TEXT NOT NULL REFERENCES events(event_id),
    envelope TEXT NOT NULL CHECK(json_valid(envelope))
);
CREATE INDEX relationships_source ON relationships(source_event_id);
CREATE INDEX relationships_target ON relationships(target_event_id);
