# Campus Eats

Campus Eats lets students pre-order canteen food for a future pickup slot today. Students can track, cancel pending orders, reorder past orders, and rate collected items. Admins manage orders and menu availability, set slot capacity, and review sales and ratings.

## Run locally

1. Install Python 3.10 or newer.
2. Create a virtual environment and install dependencies:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and set unique private values for `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TOTP_ENCRYPTION_KEY`, and `RECOVERY_CODE_HMAC_KEY`. Generate the TOTP key with `py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` and the recovery HMAC key with `py -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"`. Generate them separately. Keep `.env` out of Git and store production values in the hosting provider's secret settings.
4. Run `python app.py`. The app reads `.env` for local development.
5. Before the first admin login, run `py -m flask --app app create-admin-enrollment-secret`. Deliver the one-time secret to the administrator through a trusted out-of-band channel; it is printed once to the trusted terminal and is never returned by the web app. At `/admin/login`, submit it with the admin credentials, then enroll an authenticator and save the recovery codes securely.
6. Open `http://localhost:5000/student/register` and register with a real email address. The development console backend prints the verification message locally; open its link to verify, then sign in with email and password. Console delivery is refused in production.

Existing accounts are migrated with a null, unverified email; student IDs, orders, and order ownership remain unchanged. Students can use **Add and verify your email** with their existing student ID and password to associate a real address. Student ID alone is not an authentication method, and no email addresses are invented.

The app initializes and safely migrates the existing `food_orders.db` when imported by Flask or a WSGI server. Back up the database before deploying updates. Do not delete or recreate it to resolve migration issues.

## Features

- Student registration and email/password login with normalized, unique addresses, hashed passwords, and one-time migration of legacy plaintext passwords.
- Single-use, expiring email verification links; existing unverified accounts can securely associate a real email, and verification can be resent without disclosing account existence.
- Session-based student identity, protected ordering and order history.
- Searchable menu, category filters, image fallback, cart, and server-calculated totals.
- Same-day future pickup slots with a configurable per-slot capacity and transaction-safe order creation.
- Student order tracking, pending-order cancellation, reorder at current prices, ready notifications while the page is open, and one rating per item on collected orders.
- Admin order status management with mandatory approval, menu editing and sold-out/restore controls, 7/30-day sales charts, best sellers, busiest slots, and item rating averages.
- Admin TOTP multi-factor authentication with one-time recovery codes, login rate limiting, and an audit trail for administrative changes.
- CSRF protection on all form and API writes; user-provided text is escaped before it is placed into HTML.
- UTC timestamps displayed in Asia/Kolkata time.

Orders move through `pending → approved → preparing → ready → collected`. Pending orders may instead be rejected by an admin or cancelled by their student owner.

## Configuration

See `.env.example` for required variables. `FLASK_DEBUG` defaults to off. The TOTP encryption and recovery-code HMAC keys must be distinct. Keep `TOTP_ENCRYPTION_KEY` unchanged while encrypted MFA secrets use it. Save recovery codes outside the application; admins can replace them from the dashboard. Set `DATABASE_PATH` to choose a database location, and set `FLASK_HTTPS=1` when serving through HTTPS so session cookies are marked secure. Set `PORT` to change the local server port.

For local email verification, use `APP_ENV=development`, `EMAIL_BACKEND=console`, and a local `PUBLIC_BASE_URL`. The console backend is only available in development. Production must use `APP_ENV=production`, `EMAIL_BACKEND=ses`, an HTTPS `PUBLIC_BASE_URL`, `AWS_REGION`, and a verified `EMAIL_FROM_ADDRESS`; provide AWS credentials through the normal AWS credential chain or an instance/task role, never in source or `.env.example`. SES sending access and verified identities are prerequisites; this application does not assume production access or sandbox removal. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Tests

Install the development dependencies in `requirements.txt`, then run `pytest`. Tests use temporary databases and an in-memory email backend; they do not modify the shipped database or send real email.

For production deployment, use a WSGI server such as Gunicorn and set the required environment variables in the hosting platform. See [DEPLOYMENT.md](DEPLOYMENT.md).
