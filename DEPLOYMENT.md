# Deployment

Campus Eats reads `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOTP_ENCRYPTION_KEY`, and `RECOVERY_CODE_HMAC_KEY` from the environment. Set unique values in your secret manager; never commit `.env` or print secret values in deployment logs. Generate `TOTP_ENCRYPTION_KEY` with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and generate `RECOVERY_CODE_HMAC_KEY` separately with `python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"`. The application rejects missing, malformed, or identical current key material.

## Student email verification

Configure `APP_ENV=production`, `EMAIL_BACKEND=ses`, `PUBLIC_BASE_URL=https://<your-verified-host>`, `AWS_REGION`, and `EMAIL_FROM_ADDRESS`. The sender identity must be verified in Amazon SES. Grant the application identity only the SES send permissions it needs; use an instance/task role or the standard AWS credential chain, not hardcoded credentials. SES sandbox restrictions and production access are managed separately in AWS; the application does not assume they have been removed.

The development-only `console` email backend is rejected in production. Verification tokens are random, single-use, expire after 30 minutes, and are stored only as hashes. The email link keeps the token in the URL fragment until the user submits the CSRF-protected verification form, so it is not sent in the HTTP request path. Production delivery errors must be monitored through application/provider health metrics; token contents are not written to production logs.

Existing student rows migrate with no email and `email_verified=0`; existing student IDs, order ownership, and history are retained. Students associate an actual address through **Add and verify your email**, authenticating with both their existing student ID and password. Student ID alone does not authenticate, existing addresses are never invented or automatically verified, and email login is enabled only after verification. Registration, verification, and resend routes are rate-limited and use generic responses where account existence could otherwise be disclosed.

The current in-memory rate limiter is per process only. For multiple workers or AWS Lambda instances, replace it with a shared backend before relying on registration, login, or verification limits.

Keep the existing `TOTP_ENCRYPTION_KEY` unchanged during this upgrade so stored encrypted TOTP seeds remain decryptable. Back up the database and that key in separate, access-controlled locations. Rotating the TOTP key requires a planned decrypt-and-re-encrypt migration while the old key is available; this release does not silently replace it.

Before the first admin login, run `py -m flask --app app create-admin-enrollment-secret --expires-minutes 30` from a trusted operator terminal. The command prints a random, one-time enrollment secret once; deliver it out of band and do not put it in chat, tickets, shell history, or logs. The database stores only its hash and expiry. The admin must submit it with the configured admin credentials, then verify TOTP enrollment. The token expires and cannot be reused. There is no public admin-registration route.

Older releases used `TOTP_ENCRYPTION_KEY` to HMAC recovery codes. The database migration tags those existing hashes as `legacy-v1` without changing encrypted TOTP seeds. For databases with existing recovery hashes, set `LEGACY_RECOVERY_CODE_HMAC_KEY` to the exact prior TOTP key and `LEGACY_RECOVERY_CODE_HMAC_KEY_ID=legacy-v1`; startup refuses to serve recovery codes if the required key is absent. New codes use `RECOVERY_CODE_HMAC_KEY` and `RECOVERY_CODE_HMAC_KEY_ID` (default `v2`). After an admin signs in, use **Regenerate recovery codes** to replace legacy hashes with current-key hashes. Keep the legacy key until all old hashes are replaced, then remove it. For future recovery-key rotation, assign a new key ID and retain the previous key/ID as the legacy pair until recovery codes are regenerated.

Install dependencies with `pip install -r requirements.txt`, then start the WSGI app with:

```sh
gunicorn -w 2 -b 0.0.0.0:${PORT:-5000} app:app
```

Database tables and safe, repeatable migrations initialize when the app is imported, including under Gunicorn. Set `DATABASE_PATH` to a persistent writable path for `food_orders.db`. Back up this database before deployment; never delete or recreate it to apply an update.

Serve the app over HTTPS and set `FLASK_HTTPS=1` (or `SESSION_COOKIE_SECURE=1`) when TLS terminates at a proxy or gateway so session cookies always use the secure flag. `FLASK_DEBUG` defaults to off and should stay off in production. Save recovery codes securely; they can be regenerated from the admin dashboard, which invalidates the prior set.

Login rate limiting is in-memory and only protects a single application process. It is not sufficient for multiple AWS Lambda instances; use a shared rate-limit backend when moving to AWS. Lambda also needs a durable writable `DATABASE_PATH`; the packaged application directory and `/tmp` are not durable shared SQLite storage. Configure a supported persistent mount and validate SQLite locking/concurrency before use. Configure the adapter's trusted client-IP source for rate limits and audit records; do not trust arbitrary forwarded headers.

For local development, copy `.env.example` to `.env`, set private values, then run `python app.py`. See [README.md](README.md) for installation and test instructions.
