CREATE TABLE IF NOT EXISTS tool_definition_state (
    trail_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_instance TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    first_event_id TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_event_id TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (trail_id, source_type, source_instance, tool_name)
);