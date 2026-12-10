-- catalog_version records which tool catalog was active when the run was created.
-- NULL is valid for runs created before this migration or in tests that register
-- tools manually rather than loading a catalog file.
ALTER TABLE action_runs ADD COLUMN catalog_version TEXT;
