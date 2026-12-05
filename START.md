# Quick start

1. Install Python 3.10+ and run `pip install -r requirements.txt`.
2. Copy `.env.example` to `.env` and replace the placeholder secret and admin credentials with private values.
3. Start the server with `python app.py`.
4. Visit `http://localhost:5000/student/register` to create a student account. Admins sign in at `http://localhost:5000/admin/login`.

The database initializes automatically and existing databases are upgraded in place. Back up `food_orders.db` before upgrading; do not delete it to troubleshoot an error.

For tests, install the requirements and run `pytest`. Read [README.md](README.md) for features and [DEPLOYMENT.md](DEPLOYMENT.md) for production setup.
