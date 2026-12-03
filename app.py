from flask import Flask, render_template, request, jsonify, session, redirect, url_for
import sqlite3
from datetime import datetime
import os
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = 'REDACTED-SECRET-KEY'

# ----- Admin credentials (change these before deploying) -----
ADMIN_USERNAME = 'admin'
ADMIN_PASSWORD = 'REDACTED-ADMIN-PASSWORD'


# ----- Auth decorators -----

def login_required_student(f):
    """Protect routes that only logged-in students may access."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('role') != 'student':
            return redirect(url_for('student_login'))
        return f(*args, **kwargs)
    return decorated


def login_required_admin(f):
    """Protect routes that only logged-in admins may access."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('role') != 'admin':
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated

DB_PATH = 'food_orders.db'

def get_db():
    """Create database connection"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database tables and sample data"""
    conn = get_db()
    cursor = conn.cursor()
    
    # Create tables
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS menu (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            category TEXT NOT NULL,
            available BOOLEAN DEFAULT 1,
            image_url TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL,
            student_id TEXT NOT NULL,
            phone TEXT NOT NULL,
            order_time TEXT NOT NULL,
            pickup_time TEXT NOT NULL,
            total_amount REAL NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            menu_item_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            price REAL NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(id),
            FOREIGN KEY (menu_item_id) REFERENCES menu(id)
        )
    ''')

    # Add location column to orders if it doesn't exist yet (safe migration)
    try:
        cursor.execute('ALTER TABLE orders ADD COLUMN location TEXT DEFAULT ""')
    except Exception:
        pass  # column already exists

    # Students registration table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    
    # Insert sample menu items if table is empty
    cursor.execute('SELECT COUNT(*) FROM menu')
    if cursor.fetchone()[0] == 0:
        sample_items = [
            ('Veg Biryani', 'Aromatic basmati rice with vegetables', 80, 'Main Course', '/static/images/biryani.jpg'),
            ('Chicken Biryani', 'Spicy chicken biryani with raita', 120, 'Main Course', '/static/images/chicken-biryani.jpg'),
            ('Paneer Tikka', 'Grilled paneer with spices', 100, 'Snacks', '/static/images/paneer.jpg'),
            ('Samosa (2 pcs)', 'Crispy fried samosas with chutney', 30, 'Snacks', '/static/images/samosa.jpg'),
            ('Dosa', 'South Indian crispy dosa', 60, 'Breakfast', '/static/images/dosa.jpg'),
            ('Idli (4 pcs)', 'Steamed rice cakes with sambhar', 40, 'Breakfast', '/static/images/idli.jpg'),
            ('Thali', 'Complete meal with rice, roti, dal, sabzi', 90, 'Main Course', '/static/images/thali.jpg'),
            ('Sandwich', 'Grilled vegetable sandwich', 50, 'Snacks', '/static/images/sandwich.jpg'),
            ('Chai', 'Hot Indian tea', 15, 'Beverages', '/static/images/chai.jpg'),
            ('Coffee', 'Hot coffee', 20, 'Beverages', '/static/images/coffee.jpg'),
            ('Pasta', 'Italian style pasta with vegetables', 70, 'Main Course', '/static/images/pasta.jpg'),
            ('Burger', 'Veg burger with fries', 80, 'Snacks', '/static/images/burger.jpg'),
        ]
        
        cursor.executemany(
            'INSERT INTO menu (name, description, price, category, image_url) VALUES (?, ?, ?, ?, ?)',
            sample_items
        )
        print('Sample menu items added')
    
    conn.commit()
    conn.close()

# ----------------------------------------------------------------
# Student Auth Routes
# ----------------------------------------------------------------

@app.route('/student/login', methods=['GET', 'POST'])
def student_login():
    """Student login page."""
    if session.get('role') == 'student':
        return redirect(url_for('index'))

    error = None
    if request.method == 'POST':
        sid      = request.form.get('student_id', '').strip()
        password = request.form.get('password', '').strip()

        conn   = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM students WHERE student_id = ? AND password = ?', (sid, password))
        student = cursor.fetchone()
        conn.close()

        if student:
            session['role']         = 'student'
            session['student_id']   = student['student_id']
            session['student_name'] = student['name']
            session['phone']        = student['phone']
            return redirect(url_for('index'))
        else:
            error = 'Invalid Student ID or password.'

    return render_template('student_login.html', error=error)


@app.route('/student/register', methods=['GET', 'POST'])
def student_register():
    """Student registration page."""
    if session.get('role') == 'student':
        return redirect(url_for('index'))

    error   = None
    success = None
    if request.method == 'POST':
        name     = request.form.get('name', '').strip()
        sid      = request.form.get('student_id', '').strip()
        phone    = request.form.get('phone', '').strip()
        password = request.form.get('password', '').strip()
        confirm  = request.form.get('confirm_password', '').strip()

        if not all([name, sid, phone, password, confirm]):
            error = 'All fields are required.'
        elif password != confirm:
            error = 'Passwords do not match.'
        else:
            try:
                conn   = get_db()
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT INTO students (student_id, name, phone, password) VALUES (?, ?, ?, ?)',
                    (sid, name, phone, password)
                )
                conn.commit()
                conn.close()
                success = 'Account created! You can now log in.'
            except sqlite3.IntegrityError:
                error = 'Student ID already registered.'

    return render_template('student_register.html', error=error, success=success)


@app.route('/student/logout')
def student_logout():
    session.clear()
    return redirect(url_for('student_login'))


# ----------------------------------------------------------------
# Admin Auth Routes
# ----------------------------------------------------------------

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    """Admin login page."""
    if session.get('role') == 'admin':
        return redirect(url_for('admin'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session['role']     = 'admin'
            session['username'] = username
            return redirect(url_for('admin'))
        else:
            error = 'Invalid username or password.'

    return render_template('admin_login.html', error=error)


@app.route('/admin/logout')
def admin_logout():
    session.clear()
    return redirect(url_for('admin_login'))


# ----------------------------------------------------------------
# Main Routes (protected)
# ----------------------------------------------------------------

@app.route('/')
@login_required_student
def index():
    """Student ordering page"""
    return render_template('index.html',
                           student_name=session.get('student_name', ''),
                           student_id=session.get('student_id', ''),
                           phone=session.get('phone', ''))


@app.route('/admin')
@login_required_admin
def admin():
    """Admin dashboard"""
    return render_template('admin.html')


# ----------------------------------------------------------------
# API Routes
# ----------------------------------------------------------------

@app.route('/menu')
@login_required_student
def get_menu():
    """API: Get all available menu items"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM menu WHERE available = 1')
    items = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(items)


@app.route('/order', methods=['POST'])
@login_required_student
def place_order():
    """API: Place a new order"""
    data = request.json

    student_name = data.get('student_name')
    student_id   = data.get('student_id')
    phone        = data.get('phone')
    pickup_time  = data.get('pickup_time')
    location     = data.get('location', '')
    items        = data.get('items', [])

    if not all([student_name, student_id, phone, pickup_time, items]):
        return jsonify({'error': 'Missing required fields'}), 400

    conn   = get_db()
    cursor = conn.cursor()

    item_ids     = [str(item['id']) for item in items]
    placeholders = ','.join('?' * len(item_ids))
    cursor.execute(f'SELECT * FROM menu WHERE id IN ({placeholders})', item_ids)
    menu_items = {row['id']: dict(row) for row in cursor.fetchall()}

    total_amount = sum(
        menu_items[item['id']]['price'] * item['quantity']
        for item in items if item['id'] in menu_items
    )

    order_time = datetime.now().isoformat()
    cursor.execute(
        'INSERT INTO orders (student_name, student_id, phone, order_time, pickup_time, total_amount, location) VALUES (?, ?, ?, ?, ?, ?, ?)',
        (student_name, student_id, phone, order_time, pickup_time, total_amount, location)
    )
    order_id = cursor.lastrowid

    for item in items:
        if item['id'] in menu_items:
            cursor.execute(
                'INSERT INTO order_items (order_id, menu_item_id, quantity, price) VALUES (?, ?, ?, ?)',
                (order_id, item['id'], item['quantity'], menu_items[item['id']]['price'])
            )

    conn.commit()
    conn.close()

    return jsonify({'success': True, 'orderId': order_id, 'totalAmount': total_amount})


@app.route('/my-orders')
@login_required_student
def my_orders():
    """Student order tracking page."""
    return render_template('my_orders.html',
                           student_name=session.get('student_name', ''),
                           student_id=session.get('student_id', ''))


@app.route('/my-orders/data')
@login_required_student
def my_orders_data():
    """API: Return the logged-in student's orders."""
    sid    = session.get('student_id')
    conn   = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT o.*,
               GROUP_CONCAT(m.name || ' x' || oi.quantity, ', ') as items
        FROM orders o
        LEFT JOIN order_items oi ON o.id = oi.order_id
        LEFT JOIN menu m ON oi.menu_item_id = m.id
        WHERE o.student_id = ?
        GROUP BY o.id
        ORDER BY o.created_at DESC
    ''', (sid,))
    orders = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(orders)


@app.route('/admin/orders')
@login_required_admin
def get_orders():
    """API: Get all orders with items"""
    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute('''
        SELECT o.*,
               GROUP_CONCAT(m.name || ' x' || oi.quantity, ', ') as items
        FROM orders o
        LEFT JOIN order_items oi ON o.id = oi.order_id
        LEFT JOIN menu m ON oi.menu_item_id = m.id
        GROUP BY o.id
        ORDER BY o.created_at DESC
    ''')

    orders = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(orders)


@app.route('/admin/orders/<int:order_id>/status', methods=['PUT'])
@login_required_admin
def update_order_status(order_id):
    """API: Update order status"""
    data   = request.json
    status = data.get('status')

    if not status:
        return jsonify({'error': 'Status is required'}), 400

    conn   = get_db()
    cursor = conn.cursor()
    cursor.execute('UPDATE orders SET status = ? WHERE id = ?', (status, order_id))
    conn.commit()
    conn.close()

    return jsonify({'success': True})

if __name__ == '__main__':
    init_db()

    print('=' * 60)
    print('Campus Eats - Food Pre-Order System')
    print('=' * 60)
    print('Student Login: http://localhost:5000/student/login')
    print('Admin Login:   http://localhost:5000/admin/login')
    print(f'Admin creds:   {ADMIN_USERNAME} / {ADMIN_PASSWORD}')
    print('=' * 60)

    app.run(debug=True, host='0.0.0.0', port=5000)
