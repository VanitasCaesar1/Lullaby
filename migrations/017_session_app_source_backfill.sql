-- Sessions created by logins that sent only a client_id (the website's password
-- login, curl/test logins) were stored with app_source NULL, so the per-app cap
-- never counted them and they piled up (one test account had 59 "active").
-- Label them the way login now does: client_id, else 'other'. The next login
-- in each bucket then trims the oldest past the cap.
UPDATE sessions
SET app_source = COALESCE(NULLIF(TRIM(client_id), ''), 'other')
WHERE app_source IS NULL OR TRIM(app_source) = '';
