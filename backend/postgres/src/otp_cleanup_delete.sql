WITH dead AS MATERIALIZED (
    SELECT r.request_tag
    FROM app.otp_login_requests r
    JOIN app.account_otp_defences d ON d.account_id = r.account_id
    WHERE r.account_id = ANY($3::uuid[])
      AND r.expires_at <= pg_catalog.to_timestamp($1::bigint)
      AND (d.sign_in_challenge_id IS DISTINCT FROM r.challenge_id OR d.sign_in_in_flight_attempt_id IS NULL)
      AND (d.account_creation_challenge_id IS DISTINCT FROM r.challenge_id OR d.account_creation_in_flight_attempt_id IS NULL)
      AND (d.old_email_for_change_challenge_id IS DISTINCT FROM r.challenge_id OR d.old_email_for_change_in_flight_attempt_id IS NULL)
      AND (d.new_email_for_change_challenge_id IS DISTINCT FROM r.challenge_id OR d.new_email_for_change_in_flight_attempt_id IS NULL)
      AND (d.defensive_old_email_challenge_id IS DISTINCT FROM r.challenge_id OR d.defensive_old_email_in_flight_attempt_id IS NULL)
    ORDER BY r.expires_at, r.request_tag LIMIT $2
)
DELETE FROM app.otp_login_requests r USING dead
WHERE r.request_tag = dead.request_tag
  AND r.account_id = ANY($3::uuid[])
  AND r.expires_at <= pg_catalog.to_timestamp($1::bigint)
