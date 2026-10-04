ALTER TABLE trails ADD COLUMN title TEXT;
ALTER TABLE trails ADD COLUMN title_event_id TEXT REFERENCES events(event_id);
ALTER TABLE trails ADD COLUMN title_timestamp TEXT;
ALTER TABLE trails ADD COLUMN title_kind TEXT;
CREATE INDEX trails_recent ON trails(last_activity,trail_id);
CREATE INDEX trails_started ON trails(started_at,trail_id);
