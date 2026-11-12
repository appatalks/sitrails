CREATE TABLE IF NOT EXISTS source_cursors (
    source TEXT PRIMARY KEY,
    checkpoint TEXT NOT NULL CHECK(json_valid(checkpoint))
);
CREATE TABLE IF NOT EXISTS metric_checkpoint_revisions (
    source TEXT NOT NULL,
    revision TEXT NOT NULL,
    timestamp TEXT,
    PRIMARY KEY(source, revision)
);
CREATE INDEX IF NOT EXISTS metric_checkpoint_age ON metric_checkpoint_revisions(
    source, timestamp, revision
);
CREATE TABLE IF NOT EXISTS sdk_records (
    trail_id TEXT NOT NULL REFERENCES trails(trail_id),
    record_id TEXT NOT NULL,
    event_id TEXT REFERENCES events(event_id),
    generation TEXT,
    PRIMARY KEY(trail_id, record_id)
);
CREATE INDEX IF NOT EXISTS events_sdk_tool ON events(
    trail_id, json_extract(envelope,'$.attributes.tool_call_id'), seq
) WHERE kind IN ('tool.started','assistant.reasoning');
CREATE INDEX IF NOT EXISTS events_sdk_request ON events(
    trail_id, json_extract(envelope,'$.attributes.sdk_request_id'), seq
);
CREATE INDEX IF NOT EXISTS events_sdk_turn ON events(
    trail_id, json_extract(envelope,'$.attributes.turn_id')
) WHERE kind='assistant.turn_start';
CREATE INDEX IF NOT EXISTS events_enrichment ON events(
    json_extract(envelope,'$.attributes.enriches_event_id'), seq
) WHERE kind='capture.payload';
CREATE TABLE IF NOT EXISTS native_requests (
    source TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    generation TEXT NOT NULL,
    request TEXT NOT NULL CHECK(json_valid(request)),
    summary TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(summary)),
    PRIMARY KEY(source, generation, ordinal)
);
CREATE TABLE IF NOT EXISTS receipt_baselines (
    receipt_key TEXT PRIMARY KEY,
    numeric_digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_sdk_user_seq ON events(seq)
WHERE kind='user.message'
AND json_extract(envelope,'$.source.type')='copilot_session';
