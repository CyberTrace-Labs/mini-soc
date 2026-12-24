from getpass import getpass
from werkzeug.security import generate_password_hash
from database import get_db_connection
 
 
def create_user(username, role):
    conn = get_db_connection()
 
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()
 
        if existing:
            print(f"{username} already exists.")
            return
 
        password = getpass(f"Password for {username}: ")
        confirm = getpass("Confirm password: ")
 
        if len(password) < 12 or password != confirm:
            print("Invalid password or mismatch.")
            return
 
        password_hash = generate_password_hash(
            password, method="scrypt"
        )
 
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role)
        )
 
        conn.commit()
        print(f"{username} created successfully!")
 
    finally:
        conn.close()
 
 
if __name__ == "__main__":
    create_user("admin", "admin")
    create_user("employee", "employee")


