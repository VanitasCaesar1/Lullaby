-- Step-up proofs are every client's, not Treato Health's: `POST /account/step-up` makes them and
-- the console, reauth, SSO linking and factor changes spend them. The table loses its `health_`
-- prefix; its rows, columns and constraints are unchanged.
ALTER TABLE health_step_up_proofs RENAME TO step_up_proofs;
ALTER TABLE step_up_proofs RENAME CONSTRAINT health_step_up_proofs_pkey TO step_up_proofs_pkey;
ALTER TABLE step_up_proofs RENAME CONSTRAINT health_step_up_proofs_user_id_fkey TO step_up_proofs_user_id_fkey;
ALTER TABLE step_up_proofs RENAME CONSTRAINT health_step_up_proofs_session_id_fkey TO step_up_proofs_session_id_fkey;
