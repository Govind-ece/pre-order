# Deployment Guide

## Local Development (What you have now)

The app is already running! Access it at:
- Student View: http://localhost:5000
- Admin Panel: http://localhost:5000/admin

## For Production Deployment

### Option 1: Deploy to Render (Free Tier)

1. Push your code to GitHub
2. Create account at https://render.com
3. Click "New +" → "Web Service"
4. Connect your GitHub repo
5. Configure:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app`
   - Add `gunicorn` to requirements.txt first

### Option 2: Deploy to PythonAnywhere (Free Tier)

1. Create account at https://pythonanywhere.com
2. Upload your project files
3. Create a new web app (Flask)
4. Point it to your `app.py`
5. Done!

### Option 3: Deploy on College Server

If your college has a Linux server:

```bash
# 1. Copy files to server
scp -r * user@server:/path/to/app/

# 2. SSH into server
ssh user@server

# 3. Install dependencies
cd /path/to/app/
pip install -r requirements.txt

# 4. Run with gunicorn (production server)
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app

# Or use screen to keep it running
screen -S campus-eats
python app.py
# Press Ctrl+A then D to detach
```

## Production Improvements

### 1. Add Gunicorn to requirements.txt

```txt
Flask==3.1.3
gunicorn==21.2.0
```

### 2. Create a production config

Create `config.py`:
```python
import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'change-this-in-production'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or 'sqlite:///food_orders.db'
```

### 3. Enable HTTPS

For production, always use HTTPS. Most cloud platforms (Render, Heroku, etc.) provide this automatically.

### 4. Add Authentication

For admin panel, add basic auth:

```python
from flask_httpauth import HTTPBasicAuth
auth = HTTPBasicAuth()

users = {
    "admin": "password123"  # Change this!
}

@auth.verify_password
def verify_password(username, password):
    if username in users and users[username] == password:
        return username

@app.route('/admin')
@auth.login_required
def admin():
    return render_template('admin.html')
```

### 5. Database Backups

Schedule regular backups of `food_orders.db`:

```bash
# Linux cron job (runs daily at 2 AM)
0 2 * * * cp /path/to/food_orders.db /path/to/backups/food_orders_$(date +\%Y\%m\%d).db
```

## Environment Variables

For production, use environment variables:

```bash
export SECRET_KEY="your-secret-key-here"
export FLASK_ENV="production"
```

## Monitoring

Add basic logging:

```python
import logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In your routes:
logger.info(f"Order #{order_id} placed by {student_name}")
```

## Scaling Considerations

For larger deployments:
1. Use PostgreSQL instead of SQLite
2. Add caching (Redis) for menu items
3. Implement rate limiting
4. Add CDN for static assets
5. Use load balancer for multiple instances

## Security Checklist

- [ ] Change default SECRET_KEY
- [ ] Add authentication to admin panel
- [ ] Enable HTTPS
- [ ] Sanitize all user inputs
- [ ] Set up CORS properly
- [ ] Regular database backups
- [ ] Rate limit API endpoints
- [ ] Keep dependencies updated

## Support & Maintenance

- Monitor error logs regularly
- Keep Flask and dependencies updated
- Backup database before updates
- Test changes locally first
- Have rollback plan ready

---

Need help? Check the main README.md or Flask documentation.
