# SecurePortal — Monitored Target Web Application

SecurePortal is a Flask authentication web application integrated with **SOC in a Box** via REST API (`POST /api/events`).

## Features
1. **Registration Page** (`/register`) — Input validation, PBKDF2/Scrypt password hashing, emits `user_registered`.
2. **Login Page** (`/login`) — Rate-limited authentication, secure session cookies, emits `login_success` / `login_failed`.
3. **User Dashboard** (`/dashboard`) — Protected route (`@login_required`), displays user profile and recent activity, emits `page_visit`.
4. **Logout** (`/logout`) — Clears session and emits `logout`.
5. **Activity History** (`/activity`) — Filterable audit ledger with SOC delivery status.
6. **Controlled Security Demonstration Mode** (`/admin/monitoring`) — Submits 5 incorrect login attempts through `/login` so SOC independently detects `DET-BRUTE-01` (CRITICAL).

## Configuration (`.env`)
Copy `.env.example` to `.env` and configure:
- `SOC_API_URL=http://127.0.0.1:5001/api/events`
- `SOC_API_KEY=soc-secret-key-2026`

## Running
```bash
pip3 install -r requirements.txt
python3 app.py
```
Open `http://127.0.0.1:5000`.

## Testing
```bash
python3 test_secureportal.py
```
