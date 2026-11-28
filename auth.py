from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection

def register_user(username, password, email, city, country):
    conn = get_db_connection()
    cursor = conn.cursor()

    # Check if username exists
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        return False, "Username already exists."

    hashed_password = generate_password_hash(password)

    cursor.execute("""
        INSERT INTO users (username, password, email, city, country)
        VALUES (?, ?, ?, ?, ?)
    """, (username, hashed_password, email, city, country))

    conn.commit()
    conn.close()

    return True, "Registration successful."

def login_user(username, password):
    conn = get_db_connection()
    cursor = conn.cursor()

    # Check admin first
    cursor.execute("SELECT * FROM admin WHERE username = ?", (username,))
    admin = cursor.fetchone()

    if admin and check_password_hash(admin["password"], password):
        conn.close()
        return True, "admin"

    # Check normal user
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()

    if user and check_password_hash(user["password"], password):
        conn.close()
        return True, "user"

    conn.close()
    return False, None