import sqlite3
import streamlit as st
 
from pathlib import Path
from werkzeug.security import check_password_hash
 
 
USER_DB = (
    Path(__file__).resolve().parent.parent
    / "web-app"
    / "instance"
    / "cybertrace.db"
)
 
 
def get_user(username=None, user_id=None):
 
    conn = sqlite3.connect(
        USER_DB.as_uri() + "?mode=ro",
        uri=True
    )
 
    conn.row_factory = sqlite3.Row
 
    try:
 
        if user_id is not None:
 
            return conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()
 
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
 
    finally:
        conn.close()
 
 
def get_current_investigator():
 
    user_id = st.session_state.get("soc_user_id")
 
    if user_id is None:
        raise PermissionError(
            "Authentication required."
        )
 
    try:
        user = get_user(user_id=user_id)
 
    except sqlite3.Error as error:
        raise PermissionError(
            "Authentication service unavailable."
        ) from error
 
    if user is None or user["role"] != "admin":
        raise PermissionError(
            "Administrator access required."
        )
 
    return {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"]
    }
 
 
def is_current_admin():
 
    try:
        get_current_investigator()
        return True
 
    except PermissionError:
        return False
 
def require_admin():
 
    if is_current_admin():
 
        investigator = get_current_investigator()
 
        st.sidebar.success(
            "Authenticated SOC Administrator"
        )
 
        st.sidebar.caption(
            f"Investigator: {investigator['username']}"
        )
 
        if st.sidebar.button(
            "SOC Logout",
            key="soc_logout"
        ):
 
            st.session_state.pop("soc_user_id", None)
 
            st.rerun()
 
        return
 
    st.session_state.pop("soc_user_id", None)
 
    st.title("CYBER TRACE")
 
    st.subheader("Restricted SOC Access")
 
    st.caption("Authorized administrators only")
 
    with st.form("soc_login", clear_on_submit=True):
 
        username = st.text_input("Username")
 
        password = st.text_input(
            "Password",
            type="password"
        )
 
        submitted = st.form_submit_button("Secure Login")
 
    if submitted:
 
        try:
 
            user = get_user(
                username=username.strip()
            )
 
            if not user or not check_password_hash(
                user["password_hash"],
                password
            ):
 
                st.error("Invalid username or password.")
 
            elif user["role"] != "admin":
 
                st.error(
                    "403 Forbidden - Admin access required."
                )
 
            else:
 
                st.session_state["soc_user_id"] = user["id"]
 
                st.rerun()
 
        except sqlite3.Error:
 
            st.error("Authentication service unavailable.")
 
    st.stop()
 