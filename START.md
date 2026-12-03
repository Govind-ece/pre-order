# 🚀 Quick Start Guide

## Running the App

1. Open terminal in this directory
2. Run:
   ```bash
   python app.py
   ```
3. Open your browser:
   - **Students**: http://localhost:5000
   - **Admin**: http://localhost:5000/admin

That's it! The database will be created automatically on first run.

## How to Use

### For Students:
1. Fill in your name, student ID, and phone number
2. Select when you want to pick up your food
3. Browse the menu and click + to add items
4. Review your order in the cart (right side)
5. Click "Place Pre-Order"
6. Save your order number!

### For Canteen Staff (Admin):
1. Go to http://localhost:5000/admin
2. See all orders in real-time
3. Update status as you prepare:
   - **Pending** → Order just received
   - **Preparing** → You're making it
   - **Ready** → Food is done, waiting for pickup
   - **Picked Up** → Student collected the order
4. Use filters to find specific orders
5. Auto-refreshes every 30 seconds

## Stopping the Server

Press `Ctrl+C` in the terminal where the server is running.

## Troubleshooting

**Port already in use?**
- Edit `app.py` and change `port=5000` to another port like `port=8000`

**Database error?**
- Delete `food_orders.db` and restart the server

**Flask not found?**
- Run: `pip install flask`

## Need Help?

Check README.md for full documentation including:
- How to add more menu items
- Customizing pickup times
- Database schema
- API endpoints

---

Built for college students who hate waiting in queues! 🍱
