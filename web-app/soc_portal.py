import os
import sys
import time
import socket
import atexit
import threading
import subprocess

from pathlib import Path
from http.client import HTTPConnection, HTTPException

from flask import (
    Blueprint,
    request,
    session,
    redirect,
    url_for,
    abort,
    current_app
)

from database import get_db_connection
from security_logger import log_event


soc_bp = Blueprint("soc", __name__)

BASE_DIR = Path(__file__).resolve().parent.parent

DASHBOARD_PATH = (
    BASE_DIR / "soc-engine" / "soc_dashboard.py"
)

LOG_PATH = (
    BASE_DIR / "soc-engine" / "instance"
    / "streamlit-launch.log"
)

SOC_URL = "http://127.0.0.1:8501"

soc_process = None
launch_lock = threading.Lock()


# Check Streamlit Health

def streamlit_ready():

    conn = HTTPConnection(
        "127.0.0.1", 8501, timeout=0.5
    )

    try:

        conn.request("GET", "/_stcore/health")

        response = conn.getresponse()

        return response.status == 200

    except (OSError, HTTPException):

        return False

    finally:

        conn.close()


def port_in_use():

    try:

        with socket.create_connection(
            ("127.0.0.1", 8501),
            timeout=0.5
        ):
            return True

    except OSError:
        return False


# Secure Streamlit Launcher

def start_streamlit():

    global soc_process

    with launch_lock:

        if (
            soc_process is None
            or soc_process.poll() is not None
        ):

            if port_in_use():
                return False, "Port 8501 is already in use."

            if not DASHBOARD_PATH.is_file():
                return False, "SOC Dashboard file not found."

            LOG_PATH.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            command = [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                str(DASHBOARD_PATH),
                "--server.address=127.0.0.1",
                "--server.port=8501",
                "--server.headless=true",
                "--theme.base=dark",
                "--browser.gatherUsageStats=false"
            ]

            environment = os.environ.copy()
            environment.pop("SECRET_KEY", None)

            with LOG_PATH.open("ab") as output:

                soc_process = subprocess.Popen(
                    command,
                    cwd=str(BASE_DIR),
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    shell=False,
                    creationflags=getattr(
                        subprocess,
                        "CREATE_NEW_PROCESS_GROUP",
                        0
                    )
                )

        deadline = time.monotonic() + 20

        while time.monotonic() < deadline:

            if soc_process.poll() is not None:
                return False, "Streamlit failed to start."

            if streamlit_ready():
                return True, "SOC is ready."

            time.sleep(0.5)

        return False, "SOC startup timed out. Try again."


# Stop launched process on normal Flask shutdown

@atexit.register
def stop_streamlit():

    if (
        soc_process is not None
        and soc_process.poll() is None
    ):

        soc_process.terminate()

        try:
            soc_process.wait(timeout=5)

        except subprocess.TimeoutExpired:
            soc_process.kill()


# Authentication and Authorization

@soc_bp.before_request
def protect_soc():

    user_id = session.get("user_id")

    if not user_id:

        log_event(
            event_type="ACCESS_DENIED",
            source_ip=request.remote_addr,
            outcome="blocked"
        )

        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        user = conn.execute(
            "SELECT role FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    finally:

        conn.close()

    if (
        not user
        or user["role"] != "admin"
        or session.get("role") != "admin"
    ):

        log_event(
            event_type="ACCESS_DENIED",
            username=session.get("username"),
            source_ip=request.remote_addr,
            outcome="blocked"
        )

        abort(403)


# Prevent caching protected responses

@soc_bp.after_request
def protect_response(response):

    response.headers["Cache-Control"] = "no-store"

    return response


# Protected Launch Route

@soc_bp.route("/admin/soc", methods=["GET", "POST"])
def portal():

    if request.method == "GET":
        return redirect(url_for("admin"))

    try:

        success, message = start_streamlit()

        if not success:
            return message, 503

        log_event(
            event_type="SOC_LAUNCHED",
            username=session.get("username"),
            source_ip=request.remote_addr,
            outcome="success"
        )

        return redirect(SOC_URL)

    except Exception:

        current_app.logger.exception(
            "SOC launch failed"
        )

        return "Unable to launch SOC.", 503