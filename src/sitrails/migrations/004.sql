CREATE TABLE preferences (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL CHECK(json_valid(value))
);
CREATE INDEX events_trail_time ON events(trail_id,timestamp,seq);
