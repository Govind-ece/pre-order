from flask import Flask, render_template, request, jsonify
import sqlite3
from datetime import datetime
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'campus-eats-secret-key'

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

# Routes
@app.route('/')
def index():
    """Student ordering page"""
    return render_template('index.html')

@app.route('/admin')
def admin():
    """Admin dashboard"""
    return render_template('admin.html')

@app.route('/menu')
def get_menu():
    """API: Get all available menu items"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM menu WHERE available = 1')
    items = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(items)

@app.route('/order', methods=['POST'])
def place_order():
    """API: Place a new order"""
    data = request.json
    
    student_name = data.get('student_name')
    student_id = data.get('student_id')
    phone = data.get('phone')
    pickup_time = data.get('pickup_time')
    items = data.get('items', [])
    
    if not all([student_name, student_id, phone, pickup_time, items]):
        return jsonify({'error': 'Missing required fields'}), 400
    
    conn = get_db()
    cursor = conn.cursor()
    
    # Get menu items and calculate total
    item_ids = [str(item['id']) for item in items]
    placeholders = ','.join('?' * len(item_ids))
    cursor.execute(f'SELECT * FROM menu WHERE id IN ({placeholders})', item_ids)
    menu_items = {row['id']: dict(row) for row in cursor.fetchall()}
    
    total_amount = sum(
        menu_items[item['id']]['price'] * item['quantity']
        for item in items if item['id'] in menu_items
    )
    
    # Insert order
    order_time = datetime.now().isoformat()
    cursor.execute(
        'INSERT INTO orders (student_name, student_id, phone, order_time, pickup_time, total_amount) VALUES (?, ?, ?, ?, ?, ?)',
        (student_name, student_id, phone, order_time, pickup_time, total_amount)
    )
    order_id = cursor.lastrowid
    
    # Insert order items
    for item in items:
        if item['id'] in menu_items:
            cursor.execute(
                'INSERT INTO order_items (order_id, menu_item_id, quantity, price) VALUES (?, ?, ?, ?)',
                (order_id, item['id'], item['quantity'], menu_items[item['id']]['price'])
            )
    
    conn.commit()
    conn.close()
    
    return jsonify({
        'success': True,
        'orderId': order_id,
        'totalAmount': total_amount
    })

@app.route('/admin/orders')
def get_orders():
    """API: Get all orders with items"""
    conn = get_db()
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
def update_order_status(order_id):
    """API: Update order status"""
    data = request.json
    status = data.get('status')
    
    if not status:
        return jsonify({'error': 'Status is required'}), 400
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('UPDATE orders SET status = ? WHERE id = ?', (status, order_id))
    conn.commit()
    conn.close()
    
    return jsonify({'success': True})

if __name__ == '__main__':
    # Initialize database on first run
    if not os.path.exists(DB_PATH):
        print('Initializing database...')
        init_db()
    else:
        # Ensure tables exist
        init_db()
    
    print('=' * 60)
    print('Campus Eats - Food Pre-Order System')
    print('=' * 60)
    print('Student View: http://localhost:5000')
    print('Admin Panel:  http://localhost:5000/admin')
    print('=' * 60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
