-- Migration 051: accounts an administrator created and invited (Wave 2, "Users, end to end").
--
-- One row per invited user: who invited, over which channel, when, and how many times the
-- invitation email went out. `channel = 'phone'` records that the account was made for a phone
-- number and the person signs in with the code sent at sign-in; no SMS is sent at invite time
-- (an SMS template needs DLT registration). The invitation itself is a one-time password link
-- (`password_resets`, seven days), so no secret lives here. Still "pending" while the user has
-- never signed in (`users.last_login IS NULL`).
--
-- ROLLBACK (manual; migrations are append-only): DROP TABLE user_invitations;

CREATE TABLE IF NOT EXISTS user_invitations (
    user_id      UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    channel      TEXT NOT NULL CHECK (channel IN ('email', 'phone')),
    invited_by   UUID,
    invited_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_sent_at TIMESTAMPTZ,
    send_count   INTEGER NOT NULL DEFAULT 0
);
