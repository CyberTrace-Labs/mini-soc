import os
from soc_portal import soc_bp
from flask import (
    Flask,
    render_template,
    request,
    session,
    redirect,
    url_for,
    abort
)
 
from database import get_db_connection
from werkzeug.security import check_password_hash
from flask_wtf.csrf import CSRFProtect, CSRFError
from security_logger import log_event
 
 
app = Flask(__name__)
 
 
# Security Configuration
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
 
csrf = CSRFProtect(app)
app.register_blueprint(soc_bp)
 
# Home
@app.route("/")
def home():
    return render_template("home.html")
 
 
# Authentication
@app.route("/login", methods=["GET", "POST"])
def login():
 
    if request.method == "POST":
 
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
 
        conn = get_db_connection()
 
        try:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()
 
        finally:
            conn.close()
 
        if user and check_password_hash(
            user["password_hash"], password
        ):
            session.clear()
 
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
 
            log_event(
                event_type="LOGIN_SUCCESS",
                username=user["username"],
                source_ip=request.remote_addr,
                outcome="success"
            )
 
            if user["role"] == "admin":
                return redirect(url_for("admin"))

            
 
        log_event(
            event_type="LOGIN_FAILED",
            username=username[:128],
            source_ip=request.remote_addr,
            outcome="failure"
        )
 
        return "Invalid username or password", 401
 
    return render_template("login.html")
 
 
# Protected Dashboard
@app.route("/dashboard")
def dashboard():
 
    if "user_id" not in session:
 
        log_event(
            event_type="ACCESS_DENIED",
            source_ip=request.remote_addr,
            outcome="blocked"
        )
 
        return redirect(url_for("login"))
 
    return render_template("dashboard.html")
 
 
# Role-Based Access Control
@app.route("/admin")
def admin():
 
    if "user_id" not in session:
 
        log_event(
            event_type="ACCESS_DENIED",
            source_ip=request.remote_addr,
            outcome="blocked"
        )
 
        return redirect(url_for("login"))
 
    if session.get("role") != "admin":
 
        log_event(
            event_type="ACCESS_DENIED",
            username=session.get("username"),
            source_ip=request.remote_addr,
            outcome="blocked"
        )
 
        abort(403)
 
    return render_template("admin.html")
 
 
# Logout
@app.route("/logout", methods=["POST"])
def logout():
 
    if "user_id" in session:
        log_event(
            event_type="LOGOUT",
            username=session.get("username"),
            source_ip=request.remote_addr,
            outcome="success"
        )
 
    session.clear()
 
    return redirect(url_for("login"))
 
 
# CSRF Security Events
@app.errorhandler(CSRFError)
def handle_csrf_error(error):
 
    log_event(
        event_type="CSRF_REJECTED",
        username=session.get("username"),
        source_ip=request.remote_addr,
        outcome="blocked"
    )
 
    return "CSRF validation failed", 400
 
 
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)

