# Campus Eats

Campus Eats lets students pre-order canteen food for a future pickup slot today. Students can track, cancel pending orders, reorder past orders, and rate picked-up items. Admins manage orders and menu availability, set slot capacity, and review sales and ratings.

## Run locally

1. Install Python 3.10 or newer.
2. Create a virtual environment and install dependencies:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and set a private `SECRET_KEY`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD`. Keep `.env` out of Git.
4. Run `python app.py`. The app reads `.env` for local development.
5. Open `http://localhost:5000/student/login`; register a student account to begin. Admins use `/admin/login` with the configured credentials.

The app initializes and safely migrates the existing `food_orders.db` when imported by Flask or a WSGI server. Back up the database before deploying updates. Do not delete or recreate it to resolve migration issues.

## Features

- Student registration and login with hashed passwords and one-time migration of legacy plaintext passwords.
- Session-based student identity, protected ordering and order history.
- Searchable menu, category filters, image fallback, cart, and server-calculated totals.
- Same-day future pickup slots with a configurable per-slot capacity and transaction-safe order creation.
- Student order tracking, pending-order cancellation, reorder at current prices, ready notifications while the page is open, and one rating per item on picked-up orders.
- Admin order status management, menu editing and sold-out/restore controls, 7/30-day sales charts, best sellers, busiest slots, and item rating averages.
- CSRF protection on all form and API writes; user-provided text is escaped before it is placed into HTML.
- UTC timestamps displayed in Asia/Kolkata time.

## Configuration

See `.env.example` for required variables. `FLASK_DEBUG` defaults to off. Set `DATABASE_PATH` to choose a database location, and set `FLASK_HTTPS=1` when serving through HTTPS so session cookies are marked secure. Set `PORT` to change the local server port.

## Tests

Install the development dependencies in `requirements.txt`, then run `pytest`. Tests use a temporary database and do not modify the shipped database.

For production deployment, use a WSGI server such as Gunicorn and set the required environment variables in the hosting platform. See [DEPLOYMENT.md](DEPLOYMENT.md).
