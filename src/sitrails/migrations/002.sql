ALTER TABLE trails ADD COLUMN capture_mode TEXT NOT NULL DEFAULT 'proxy'
    CHECK(capture_mode IN ('proxy','session'));
