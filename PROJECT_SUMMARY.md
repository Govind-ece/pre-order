# Campus Eats — implementation summary

## Implemented

- Hashed student passwords, repeatable migration of existing plaintext passwords, session-based student identity, protected order creation, and escaped dynamic page content.
- CSRF protection for browser forms and all write APIs, secret-based configuration, production-safe debug defaults, and WSGI database initialization.
- Server-side order validation, same-day future pickup slots in Asia/Kolkata, adjustable slot limits with transaction-safe capacity checks, and UTC order timestamps.
- Student order history and status tracking, pending-order cancellation, reorder at current menu prices, optional browser notifications, and one rating per item in a picked-up order.
- Admin order search/status tools, menu create/edit/sold-out/restore, a 7/30-day sales dashboard, best sellers, busiest pickup slots, ratings averages, and slot-limit controls.
- Search and category filters, image fallback, and responsive student/admin pages.
- Updated setup and deployment instructions, environment template, dependencies, and pytest coverage.

## Not enabled

Razorpay payments remain out of scope until test credentials and an unpaid-order expiry rule are configured. Cancellation currently applies only to pending orders, as requested; no paid order/refund flow is present.

## Data and credentials

The existing SQLite database is migrated in place. A local backup named `food_orders.db.backup-2026-12-05` was made before editing. Configure fresh secrets in `.env`; rotate the old hard-coded credentials because they remain in Git history.
