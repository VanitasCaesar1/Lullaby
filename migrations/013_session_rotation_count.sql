-- Add rotation_count column to sessions table (M5: prevent infinite token chains)
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS rotation_count INTEGER NOT NULL DEFAULT 0;
