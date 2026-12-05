# Deployment

Campus Eats reads `SECRET_KEY`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD` from the environment. Set them in your hosting provider's secret settings. Do not commit `.env`; `.env.example` contains placeholders only. The previous hard-coded values remain in Git history, so replace and rotate them before deployment.

Install dependencies with `pip install -r requirements.txt`, then start the WSGI app with:

```sh
gunicorn -w 2 -b 0.0.0.0:${PORT:-5000} app:app
```

Database tables and safe, repeatable migrations initialize when the app is imported, including under Gunicorn. Set `DATABASE_PATH` to a persistent writable path for `food_orders.db`. Back up this database before deployment; never delete or recreate it to apply an update.

Serve the app over HTTPS. Set `FLASK_HTTPS=1` when HTTPS terminates at the app so session cookies use the secure flag. `FLASK_DEBUG` defaults to off and should stay off in production.

For local development, copy `.env.example` to `.env`, set private values, then run `python app.py`. See [README.md](README.md) for installation and test instructions.
