CREATE TABLE url_index_events (
    event_id TEXT PRIMARY KEY REFERENCES events(event_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    incomplete INTEGER NOT NULL CHECK(incomplete IN (0, 1))
);
CREATE INDEX url_index_events_time ON url_index_events(timestamp);
CREATE TABLE url_observations (
    event_id TEXT NOT NULL REFERENCES url_index_events(event_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    PRIMARY KEY (event_id, url)
);
CREATE INDEX url_observations_url ON url_observations(url);
