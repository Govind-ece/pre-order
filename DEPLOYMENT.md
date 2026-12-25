# Deployment

Campus Eats is deployed as a Render Python web service and uses Neon PostgreSQL in production. Keep production values in Render's protected environment settings. Do not commit `.env`, database URLs, SMTP credentials, encryption keys, HMAC keys, or recovery codes. Any credentials previously committed to Git remain exposed in repository history and must be rotated before production use.

## Production environment

Set these Render environment variables:

- `APP_ENV=production`
- `EMAIL_BACKEND=smtp`
- `PUBLIC_BASE_URL=https://<your-render-host>`
- `EMAIL_FROM_ADDRESS=<verified-sender-address>`
- `SMTP_HOST=<provider-host>`
- `SMTP_PORT=587`
- `SMTP_STARTTLS=true`
- `RATE_LIMIT_BACKEND=database`
- `DATABASE_URL=<Neon PostgreSQL URL>`
- `DATABASE_SSLMODE=require`
- `TRUST_PROXY_HEADERS=1`
- `FLASK_HTTPS=1`
- `SECRET_KEY`
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD`
- `TOTP_ENCRYPTION_KEY`
- `RECOVERY_CODE_HMAC_KEY`
- `RATE_LIMIT_HMAC_KEY`

For SMTP authentication, set both `SMTP_USERNAME` and `SMTP_PASSWORD`, or neither when the relay permits unauthenticated delivery. The application always establishes STARTTLS before authentication. SMTP timeouts and provider errors are passed through the app's generic delivery-failure handling; credentials, recipients, tokens, and message contents are not logged by the SMTP backend.

The Flask, TOTP encryption, recovery-code HMAC, and rate-limit HMAC keys must be distinct. `TOTP_ENCRYPTION_KEY` must be a valid Fernet key and must remain unchanged while encrypted MFA secrets depend on it. The HMAC keys must be URL-safe base64 encodings of 32-byte values. If legacy recovery-code hashes still exist, also configure `LEGACY_RECOVERY_CODE_HMAC_KEY` and `LEGACY_RECOVERY_CODE_HMAC_KEY_ID` for their existing key; retain them until those hashes have been replaced. Never print key values.

The `render.yaml` Blueprint marks secret values for manual configuration and provides production SMTP and Neon settings. Set `PUBLIC_BASE_URL`, `DATABASE_URL`, sender address, SMTP host, and the required keys in Render before starting the service. Add SMTP username/password only when required by the relay. The configured `DATABASE_URL` must point to the intended Neon database and use TLS.

## Email delivery

Student registration, email claims, and resend requests send a plain-text verification message. Development can use `EMAIL_BACKEND=console`; tests use the in-memory backend. Production requires `EMAIL_BACKEND=smtp`, a working SMTP relay, a sender accepted by that relay, and STARTTLS. No order or admin email is currently sent. Delivery failures return generic responses and produce generic failure logs.

## PostgreSQL and migrations

Production requires PostgreSQL and `RATE_LIMIT_BACKEND=database`. Keep the rate-limit HMAC key stable across instances. Rotating it resets active rate-limit buckets. The shared limiter fails closed if PostgreSQL is unavailable.

Migrations are manual and separate from web startup. Before a schema upgrade, verify the Render environment targets the intended Neon project, branch, and database; take a provider-supported restore point or verified backup; then run this once from a trusted operator environment with the release code and protected production environment variables:

```sh
python -m flask --app app db-upgrade
```

Do not add this command to the Gunicorn start command. After it succeeds, verify the Alembic revision and expected schema before starting or updating web workers. The Render Blueprint intentionally has no `preDeployCommand`, because plan support is not assumed.

For SQLite-to-PostgreSQL transfer, first stop writes and create an external copy of the SQLite database. Run `db-upgrade` against that copy with `DATABASE_URL` unset and `DATABASE_PATH` pointing to the copy. Then configure `DATABASE_URL` for a new PostgreSQL target and run:

```powershell
py scripts\transfer_sqlite_to_postgres.py --source C:\path\to\migrated-copy.db
```

The transfer utility reads its SQLite source read-only and checks schema, foreign keys, row counts, and content checksums. Use a disposable PostgreSQL database to validate the process before production. Keep the database backup and key backups until an independent restore and application smoke test succeeds.

## Initial admin enrollment

Before the first admin login, run `python -m flask --app app create-admin-enrollment-secret --expires-minutes 30` from a trusted operator terminal. Deliver the one-time secret out of band. It expires, cannot be reused, and the database stores only its hash and expiry. The admin then submits it with the configured credentials and enrolls an authenticator.

## Validation

Run the local test suite with `python -m pytest`. Tests use temporary databases and mocked/in-memory email delivery; they do not send real email. Separately validate PostgreSQL concurrency, Neon TLS/pooling behavior, restore procedures, SMTP deliverability, Render environment configuration, and production login/MFA flows before switching traffic.
