# Campus Eats - College Food Pre-Order System

A simple and efficient food pre-ordering system designed for college students to book their meals in advance and skip the queues during busy work hours.

## Features

### For Students:
- **Browse Menu**: View all available food items with prices and descriptions
- **Filter by Category**: Quick filters for Breakfast, Main Course, Snacks, and Beverages
- **Build Your Order**: Add multiple items with custom quantities
- **Choose Pickup Time**: Select convenient pickup slots throughout the day
- **Real-time Cart**: See your order summary and total cost instantly
- **Order Confirmation**: Get an order ID to pick up your food

### For Admins:
- **Dashboard**: View all orders with real-time statistics
- **Order Management**: Update order status (Pending → Preparing → Ready → Picked Up)
- **Search & Filter**: Find orders by student name, ID, or status
- **Revenue Tracking**: Monitor today's revenue
- **Auto-refresh**: Dashboard updates automatically every 30 seconds

## Technology Stack

- **Backend**: Python 3 with Flask
- **Database**: SQLite (file-based, no setup required)
- **Frontend**: HTML, CSS, Vanilla JavaScript
- **Template Engine**: Jinja2 (Flask default)

## Installation

1. Install Flask (if not already installed):
```bash
pip install flask
```

2. Start the server:
```bash
python app.py
```

3. Open in browser:
   - Student view: http://localhost:5000
   - Admin panel: http://localhost:5000/admin

## Project Structure

```
college-food-preorder/
│
├── app.py                 # Flask server and API routes
├── food_orders.db         # SQLite database (auto-created)
│
├── templates/
│   ├── index.html        # Student ordering interface
│   └── admin.html        # Admin dashboard
│
└── static/
    └── images/           # Food item images (optional)
```

## Usage

### Students:
1. Enter your name, student ID, phone number
2. Select desired pickup time
3. Browse the menu and add items to cart
4. Click "Place Pre-Order"
5. Note your order ID for pickup

### Staff/Admin:
1. Navigate to /admin
2. View all incoming orders
3. Update order status as you prepare food
4. Mark orders as "Ready" when done
5. Mark as "Picked Up" after handover

## Configuration

### Adding Menu Items
Edit the `sample_items` list in `app.py` (around line 60):

```python
sample_items = [
    ('Item Name', 'Description', price, 'Category', '/static/images/item.jpg'),
    # Add more items...
]
```

Categories: `Breakfast`, `Main Course`, `Snacks`, `Beverages`

### Customizing Pickup Times
Edit the `<select id="pickup_time">` options in `templates/index.html`

### Port Configuration
Change `port` parameter in `app.run()` at the bottom of `app.py` (default: 5000)

## Database Schema

### tables:
- **menu**: Food items (id, name, description, price, category, available, image_url)
- **orders**: Student orders (id, student details, times, amount, status)
- **order_items**: Items in each order (order_id, menu_item_id, quantity, price)

## API Endpoints

- `GET /` - Student ordering page
- `GET /menu` - Fetch all available menu items
- `POST /order` - Place a new order
- `GET /admin` - Admin dashboard
- `GET /admin/orders` - Fetch all orders with details
- `PUT /admin/orders/:id/status` - Update order status

## Benefits

✅ **Saves Time**: No waiting in long queues during peak hours  
✅ **Better Planning**: Students can order between classes  
✅ **Kitchen Efficiency**: Staff can prepare orders in advance  
✅ **Reduced Crowding**: Smooth pickup process  
✅ **Order Tracking**: Clear status updates for transparency

## Future Enhancements

- Payment integration
- SMS/Email notifications
- Student authentication
- Order history
- Menu item availability by time slot
- Analytics and reports
- Mobile app version

## License

MIT License - Free to use and modify

## Support

For issues or questions, contact your college IT department.

---

Built to solve the problem of busy schedules during work hours in college 🎓
