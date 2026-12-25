# Campus Eats

Campus Eats lets students pre-order canteen food for a future pickup slot today. Students can track, cancel pending orders, reorder past orders, and rate collected items. Admins manage orders and menu availability, set slot capacity, and review sales, ratings, and recent audit history.

## Run locally

1. Install Python 3.10 or newer.
2. Create a virtual environment and install dependencies:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and set unique private values for `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOTP_ENCRYPTION_KEY`, and `RECOVERY_CODE_HMAC_KEY`. Generate the TOTP key with `py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and the recovery HMAC key with `py -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"`. Generate them separately. Keep `.env` out of Git and store production values in the hosting provider's secret settings.
4. Before the first run and after application upgrades, apply schema migrations:

   ```powershell
   py -m flask --app app db-upgrade
   ```

   Then run `python app.py`. The app reads `.env` for local development.

5. Before the first admin login, run `py -m flask --app app create-admin-enrollment-secret`. Deliver the one-time secret to the administrator through a trusted out-of-band channel; it is printed once to the trusted terminal and is never returned by the web app. At `/admin/login`, submit it with the admin credentials, then enroll an authenticator and save the recovery codes securely.
6. Open `http://localhost:5000/student/register` and register with a real email address. The development console backend prints the verification message locally; open its link to verify, then sign in with email and password. Console delivery is refused in production.

Existing accounts are migrated with a null, unverified email; student IDs, orders, and order ownership remain unchanged. Students can use **Add and verify your email** with their existing student ID and password to associate a real address. Student ID alone is not an authentication method, and no email addresses are invented.

Database migrations are explicit and do not run just by importing the application. Back up the database before applying an upgrade; `db-upgrade` updates the configured database only. Do not delete or recreate the database to resolve migration issues.

## Features

- Student registration and email/password login with normalized, unique addresses, hashed passwords, and one-time migration of legacy plaintext passwords.
- Single-use, expiring email verification links; existing unverified accounts can securely associate a real email, and verification can be resent without disclosing account existence.
- Session-based student identity, protected ordering and order history.
- Searchable menu, category filters, image fallback, cart, and server-calculated totals.
- Same-day future pickup slots with a configurable per-slot capacity and transaction-safe order creation.
- Retry-safe order creation using client-generated idempotency keys and a PostgreSQL capacity-row lock.
- Student order tracking, pending-order cancellation, reorder at current prices, ready notifications while the page is open, and one rating per item on collected orders.
- Admin order status management with mandatory approval, menu editing and sold-out/restore controls, 7/30-day sales charts, best sellers, busiest slots, item rating averages, and recent audit history.
- Admin TOTP multi-factor authentication with one-time recovery codes, login rate limiting, and an audit trail for administrative changes.
- CSRF protection on all form and API writes; user-provided text is escaped before it is placed into HTML.
- UTC timestamps displayed in Asia/Kolkata time.

Orders move through `pending → approved → preparing → ready → collected`. Pending orders may instead be rejected by an admin or cancelled by their student owner.

## Configuration

See `.env.example` for required variables. `FLASK_DEBUG` defaults to off. The Flask, TOTP, recovery-code HMAC, and rate-limit HMAC keys must all be distinct. Keep `TOTP_ENCRYPTION_KEY` unchanged while encrypted MFA secrets use it. Save recovery codes outside the application; admins can replace them from the dashboard. Set `DATABASE_PATH` to choose a SQLite database location. For PostgreSQL, set `DATABASE_URL` and optionally `DATABASE_SSLMODE=require`; pool size, overflow, and connection timeout can be tuned with the `DATABASE_*` variables in `.env.example`. Apply migrations with `py -m flask --app app db-upgrade` before starting the WSGI application. Set `FLASK_HTTPS=1` when serving through HTTPS so session cookies are marked secure. Set `PORT` to change the local server port.

## SQLite-to-PostgreSQL transfer

Use a dedicated, new PostgreSQL database. The transfer utility never writes to its SQLite source; it refuses a PostgreSQL target containing application data, except the exact untouched migration seed, and transfers inside one transaction. It supports safe reruns by verifying row counts and content checksums before reporting an already-completed transfer.

1. Stop application writes and make an external copy of `food_orders.db`. Run `db-upgrade` against that **copy only** with `DATABASE_URL` unset and `DATABASE_PATH` pointing at the copy.
2. Configure `DATABASE_URL` for the dedicated PostgreSQL target and use TLS (`DATABASE_SSLMODE=require` where supported). Keep the MFA keys and their key IDs unchanged.
3. Run `py scripts\transfer_sqlite_to_postgres.py --source C:\path\to\migrated-copy.db`.
4. Start the application only after reviewing the transfer result. Keep the SQLite backup and a separate protected backup of the encryption and HMAC keys.

The transfer checks source schema version requirements, SQLite foreign keys, canonical order states, existing encrypted TOTP secrets, configured recovery-code key IDs, all table row counts, and content checksums. It prints no row contents. P7's PostgreSQL integration tests used a disposable local PostgreSQL 18.7 server; this does not validate Neon or AWS Lambda behavior. Run the migration, transfer, restore, and application smoke tests against a disposable Neon database before switching users.

For local email verification, use `APP_ENV=development`, `EMAIL_BACKEND=console`, and a local `PUBLIC_BASE_URL`. The console backend is only available in development. Production must use `APP_ENV=production`, `EMAIL_BACKEND=ses`, an HTTPS `PUBLIC_BASE_URL`, `SECRETS_PROVIDER=ssm`, and a verified `EMAIL_FROM_ADDRESS`; the proposed Lambda execution role uses scoped SSM/KMS and SES permissions. SES sending access and verified identities are prerequisites; this application does not assume production access or sandbox removal. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Tests

Install the development dependencies in `requirements.txt`, then run `pytest`. Tests use temporary databases and an in-memory email backend; they do not modify the shipped database or send real email.

For production preparation, the repository includes a Lambda Web Adapter/Gunicorn container and reviewable ECR, CloudFront, S3, and Lambda templates. No AWS resources have been created; see [DEPLOYMENT.md](DEPLOYMENT.md) for deployment and validation requirements.
