"""
app.py — SecurePortal Flask Web Application
"""
import re
import time
from functools import wraps
from datetime import datetime
from collections import defaultdict
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
try:
    import secureportal.config as config
    import secureportal.models as models
    import secureportal.soc_client as soc_client
except ImportError:
    import config
    import models
    import soc_client

app = Flask(__name__)
app.config.from_object(config)
models.init_db()

_LOGIN_ATTEMPTS = defaultdict(list)


def is_rate_limited(ip: str) -> bool:
    now = time.time()
    cutoff = now - config.RATE_LIMIT_LOGIN_WINDOW_SECONDS
    _LOGIN_ATTEMPTS[ip] = [ts for ts in _LOGIN_ATTEMPTS[ip] if ts > cutoff]
    return len(_LOGIN_ATTEMPTS[ip]) >= config.RATE_LIMIT_LOGIN_MAX


def record_failed_attempt(ip: str):
    _LOGIN_ATTEMPTS[ip].append(time.time())


def reset_failed_attempts(ip: str):
    _LOGIN_ATTEMPTS.pop(ip, None)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            client_ip = soc_client.get_client_ip(request)
            soc_client.emit_security_event(
                event_type="unauthorized_access", username="ANONYMOUS", source_ip=client_ip,
                status="ATTEMPT", description=f"Unauthorized access attempt to '{request.path}'",
                method=request.method, path=request.path, status_code=401,
            )
            flash("You must be logged in to access that protected resource.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


@app.route("/")
def index():
    client_ip = soc_client.get_client_ip(request)
    username = session.get("username", "ANONYMOUS")
    soc_client.emit_security_event(
        event_type="page_visit", username=username, source_ip=client_ip,
        status="SUCCESS", description="Home page accessed", method="GET", path="/", status_code=200,
    )
    return render_template("index.html", stats=models.get_portal_stats(), soc_status=soc_client.check_soc_health())


@app.route("/register", methods=["GET", "POST"])
def register():
    client_ip = soc_client.get_client_ip(request)
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        errors = []
        if not re.match(r"^[a-zA-Z0-9_]{3,20}$", username):
            errors.append("Username must be 3-20 alphanumeric/underscore characters.")
        if not re.match(r"^[^@]+@[^@]+\.[^@]+$", email):
            errors.append("Invalid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("register.html", username=username, email=email)

        if models.get_user_by_username(username):
            flash("Username already registered.", "danger")
            return render_template("register.html", username=username, email=email)

        if models.create_user(username, email, password, role="user"):
            soc_client.emit_security_event(
                event_type="user_registered", username=username, source_ip=client_ip,
                status="SUCCESS", description=f"New user registered: '{username}'",
                method="POST", path="/register", status_code=201,
            )
            flash(f"Account '{username}' created! Please sign in.", "success")
            return redirect(url_for("login"))
        flash("Error creating account.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    client_ip = soc_client.get_client_ip(request)
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if is_rate_limited(client_ip):
            soc_client.emit_security_event(
                event_type="login_failed", username=username or "RATE_LIMITED", source_ip=client_ip,
                status="FAILURE", description=f"Rate limit exceeded from IP {client_ip}",
                method="POST", path="/login", status_code=429,
            )
            flash("Rate limit exceeded. Wait 60 seconds.", "danger")
            return render_template("login.html", username=username)

        user = models.verify_user(username, password)
        if user:
            reset_failed_attempts(client_ip)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["login_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            models.update_last_login(user["id"])

            soc_client.emit_security_event(
                event_type="login_success", username=username, source_ip=client_ip,
                status="SUCCESS", description=f"Authentication successful for '{username}'",
                method="POST", path="/login", status_code=200,
            )
            flash(f"Welcome back, {username}!", "success")
            return redirect(url_for("dashboard"))
        else:
            record_failed_attempt(client_ip)
            soc_client.emit_security_event(
                event_type="login_failed", username=username or "UNKNOWN", source_ip=client_ip,
                status="FAILURE", description=f"Failed login for '{username}'",
                method="POST", path="/login", status_code=401,
            )
            flash("Invalid username or password.", "danger")
            return render_template("login.html", username=username)
    return render_template("login.html")


@app.route("/logout", methods=["GET", "POST"])
def logout():
    client_ip = soc_client.get_client_ip(request)
    username = session.get("username", "ANONYMOUS")
    if "user_id" in session:
        soc_client.emit_security_event(
            event_type="logout", username=username, source_ip=client_ip,
            status="SUCCESS", description=f"User '{username}' signed out.",
            method=request.method, path="/logout", status_code=200,
        )
    session.clear()
    flash("Signed out successfully.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    client_ip = soc_client.get_client_ip(request)
    username = session["username"]
    soc_client.emit_security_event(
        event_type="page_visit", username=username, source_ip=client_ip,
        status="SUCCESS", description=f"Dashboard accessed by '{username}'",
        method="GET", path="/dashboard", status_code=200,
    )
    user = models.get_user_by_id(session["user_id"])
    recent = models.get_recent_logs(limit=10, username=username)
    return render_template("dashboard.html", user=user, recent_activity=recent, soc_status=soc_client.check_soc_health())


@app.route("/activity")
@login_required
def activity():
    client_ip = soc_client.get_client_ip(request)
    username = session["username"]
    filter_type = request.args.get("event_type", "ALL")
    soc_client.emit_security_event(
        event_type="page_visit", username=username, source_ip=client_ip,
        status="SUCCESS", description=f"Activity ledger inspected by '{username}'",
        method="GET", path="/activity", status_code=200,
    )
    logs = models.get_recent_logs(limit=100, username=None if session.get("role") == "admin" else username, event_type=filter_type)
    return render_template("activity.html", logs=logs, stats=models.get_portal_stats(), current_filter=filter_type)


@app.route("/admin/monitoring")
def admin_monitoring():
    client_ip = soc_client.get_client_ip(request)
    username = session.get("username", "ANONYMOUS")
    soc_client.emit_security_event(
        event_type="page_visit", username=username, source_ip=client_ip,
        status="SUCCESS", description="Admin/Demo monitoring console accessed",
        method="GET", path="/admin/monitoring", status_code=200,
    )
    return render_template(
        "admin_demo.html",
        soc_health=soc_client.check_soc_health(),
        recent_transmissions=soc_client.get_recent_transmissions(),
        stats=models.get_portal_stats(),
        soc_api_url=config.SOC_API_URL,
    )


@app.route("/demo/brute-force", methods=["POST"])
def demo_brute_force():
    client_ip = soc_client.get_client_ip(request)
    tc = app.test_client()
    for i, target in enumerate(["root", "admin", "administrator", "deploy_bot", "finance_lead"]):
        tc.post("/login", data={"username": target, "password": f"BadPass_{i}!"}, environ_base={"REMOTE_ADDR": client_ip})
    recent = soc_client.get_recent_transmissions()
    delivered = sum(1 for tx in recent[:5] if tx.get("soc_transmitted") and tx.get("event_type") == "login_failed")
    alerts = [tx["alerts_triggered"] for tx in recent[:5] if tx.get("alerts_triggered")]
    flash(f"🚨 [DEMO] Sent 5 failed logins through /login. SOC Accepted: {delivered}/5. Alerts: {len(alerts)} triggered!", "danger")
    return redirect(url_for("admin_monitoring"))


@app.route("/demo/retry-queue", methods=["POST"])
def demo_retry_queue():
    res = soc_client.retry_untransmitted_events()
    flash(f"[RETRY QUEUE] Queued: {res['total_queued']}, Delivered: {res['retransmitted_success']}", "info")
    return redirect(url_for("admin_monitoring"))


@app.route("/demo/clear-logs", methods=["POST"])
def demo_clear_logs():
    models.clear_all_portal_logs()
    soc_client._RECENT_TRANSMISSIONS.clear()
    flash("🗑️ All SecurePortal activity logs have been cleared!", "info")
    return redirect(url_for("admin_monitoring"))


@app.route("/api/soc-status")
def api_soc_status():
    return jsonify(soc_client.check_soc_health())


if __name__ == "__main__":
    print(f"🔒 Starting SecurePortal on http://{config.HOST}:{config.PORT}")
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
