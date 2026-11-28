from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file
import sqlite3
import hashlib
import random
import string
import re
import os
import threading
import io
from datetime import datetime
import uuid

app = Flask(__name__)
app.secret_key = "super_secret_key"

DATABASE = "database.db"

# ---------------------------
# NO-CACHE FOR AUTH PAGES
# ---------------------------
@app.after_request
def add_no_cache_headers(response):
    allowed_routes = {'index', 'login', 'register', 'static'}
    if request.endpoint and request.endpoint not in allowed_routes:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["Vary"] = "Cookie"
    return response

# ---------------------------
# LOGIN REQUIRED FOR ALL PAGES
# ---------------------------
@app.before_request
def require_login():
    allowed_routes = ['index', 'login', 'register', 'static']
    if request.endpoint and request.endpoint not in allowed_routes:
        if not session.get("username"):
            return redirect(url_for("login"))

# ---------------------------
# DATABASE
# ---------------------------
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )
    """)

    # Login logs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            login_time TEXT
        )
    """)

    # Cracking statistics
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS crack_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            hash_type TEXT,
            attempts INTEGER,
            result TEXT,
            date TEXT
        )
    """)

    # User complaints
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS complaints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # User feedback
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Activity logs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            username TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            time TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    # Create admin if not exists
    cursor.execute("SELECT * FROM users WHERE role = 'admin'")
    admin = cursor.fetchone()
    if not admin:
        admin_password = hashlib.sha256("admin123".encode()).hexdigest()
        cursor.execute("""
            INSERT INTO users (username, email, password, role)
            VALUES (?, ?, ?, ?)
        """, ("admin", "admin@system.com", admin_password, "admin"))
        print("Admin created → username: admin | password: admin123")

    conn.commit()
    conn.close()

init_db()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def log_activity(tool_name, status):
    username = session.get("username")
    session_id = session.get("session_id")
    if not username or not session_id:
        return

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO activity (session_id, username, tool_name, time, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_id, username, tool_name, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), status)
    )
    conn.commit()
    conn.close()

# ---------------------------
# HOME
# ---------------------------
@app.route("/")
def index():
    return render_template("index.html")

# ---------------------------
# REGISTER
# ---------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:
            flash("Passwords do not match!")
            return redirect(url_for("register"))

        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, hash_password(password))
            )
            conn.commit()
            conn.close()
            flash("Registration successful.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists.")
            return redirect(url_for("register"))
    return render_template("register.html")

# ---------------------------
# LOGIN
# ---------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = hash_password(request.form["password"])

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()

        if user and user["password"] == password:
            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["session_id"] = str(uuid.uuid4())

            # Log login
            cursor.execute(
                "INSERT INTO login_logs (username, login_time) VALUES (?, ?)",
                (username, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            )
            conn.commit()
            conn.close()

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            else:
                return redirect(url_for("user_dashboard"))
        else:
            flash("Invalid username or password.")
            conn.close()
            return redirect(url_for("login"))

    return render_template("login.html")

# ---------------------------
# LOGOUT
# ---------------------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------------------------
# USER DASHBOARD
# ---------------------------
@app.route("/user-dashboard")
def user_dashboard():
    return render_template("user_dashboard.html")

# ---------------------------
# USER: COMPLAINT
# ---------------------------
@app.route("/complaint", methods=["GET", "POST"])
def complaint():
    if session.get("role") != "user":
        return redirect(url_for("login"))
    log_activity("Complaint", "opened")

    if request.method == "POST":
        message = (request.form.get("message") or "").strip()
        if not message:
            flash("Complaint cannot be empty.")
            return redirect(url_for("complaint"))

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO complaints (username, message, created_at) VALUES (?, ?, ?)",
            (session["username"], message, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
        conn.commit()
        conn.close()
        log_activity("Complaint", "submitted")
        flash("Complaint submitted successfully.")
        return redirect(url_for("user_dashboard"))

    return render_template("complaint.html")

# ---------------------------
# USER: FEEDBACK
# ---------------------------
@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if session.get("role") != "user":
        return redirect(url_for("login"))
    log_activity("Feedback", "opened")

    if request.method == "POST":
        message = (request.form.get("message") or "").strip()
        if not message:
            flash("Feedback cannot be empty.")
            return redirect(url_for("feedback"))

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO feedback (username, message, created_at) VALUES (?, ?, ?)",
            (session["username"], message, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
        conn.commit()
        conn.close()
        log_activity("Feedback", "submitted")
        flash("Feedback submitted successfully.")
        return redirect(url_for("user_dashboard"))

    return render_template("feedback.html")

# ---------------------------
# ADMIN DASHBOARD
# ---------------------------
@app.route("/admin-dashboard")
def admin_dashboard():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()

    # User stats
    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM users WHERE role='user'")
    normal_users = cursor.fetchone()[0]

    # Banned users
    cursor.execute("PRAGMA table_info(users)")
    columns = [col[1] for col in cursor.fetchall()]
    if 'is_banned' in columns:
        cursor.execute("SELECT COUNT(*) FROM users WHERE is_banned=1")
        banned_users = cursor.fetchone()[0]
    else:
        banned_users = 0

    # Login stats
    cursor.execute("SELECT COUNT(*) FROM login_logs")
    total_logins = cursor.fetchone()[0]

    # Crack stats
    cursor.execute("SELECT COUNT(*) FROM crack_stats")
    total_cracks = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM crack_stats WHERE result != 'Not Found'")
    successful_cracks = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM crack_stats WHERE result = 'Not Found'")
    failed_cracks = cursor.fetchone()[0]

    cursor.execute("SELECT AVG(attempts) FROM crack_stats")
    avg_attempts = cursor.fetchone()[0] or 0

    # Recent entries
    cursor.execute("SELECT id, username, email, role FROM users WHERE role != 'admin' ORDER BY id DESC LIMIT 5")
    recent_users = cursor.fetchall()

    cursor.execute("SELECT * FROM login_logs ORDER BY login_time DESC LIMIT 5")
    recent_logs = cursor.fetchall()

    cursor.execute("SELECT * FROM crack_stats ORDER BY date DESC LIMIT 5")
    recent_cracks = cursor.fetchall()

    conn.close()

    return render_template("admin_dashboard.html",
                           total_users=total_users,
                           normal_users=normal_users,
                           banned_users=banned_users,
                           total_logins=total_logins,
                           total_cracks=total_cracks,
                           successful_cracks=successful_cracks,
                           failed_cracks=failed_cracks,
                           avg_attempts=avg_attempts,
                           recent_users=recent_users,
                           recent_logs=recent_logs,
                           recent_cracks=recent_cracks)

# ---------------------------
# ADMIN: VIEW COMPLAINTS
# ---------------------------
@app.route("/admin/complaints")
def view_complaints():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM complaints ORDER BY id DESC")
    complaints = cursor.fetchall()
    conn.close()

    return render_template("admin_complaints.html", complaints=complaints)

# ---------------------------
# ADMIN: VIEW FEEDBACK
# ---------------------------
@app.route("/admin/feedback")
def view_feedback():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM feedback ORDER BY id DESC")
    feedback_list = cursor.fetchall()
    conn.close()

    return render_template("admin_feedback.html", feedback_list=feedback_list)

# ---------------------------
# ADMIN: VIEW USERS
# ---------------------------
@app.route("/admin/users")
def view_users():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM users")
    users = cursor.fetchall()
    conn.close()
    return render_template("admin_users.html", users=users)

# ---------------------------
# ADMIN: DELETE USER
# ---------------------------
@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()

    flash("User deleted successfully.")
    return redirect(url_for("admin_dashboard"))

# ---------------------------
# ADMIN: BAN USER
# ---------------------------
@app.route("/admin/ban_user/<int:user_id>", methods=["POST"])
def ban_user(user_id):
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()

    # Add is_banned column if not exists
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN is_banned INTEGER DEFAULT 0")
        conn.commit()
    except sqlite3.OperationalError:
        pass

    cursor.execute("UPDATE users SET is_banned=1 WHERE id=?", (user_id,))
    conn.commit()
    conn.close()

    flash("User banned successfully.")
    return redirect(url_for("admin_dashboard"))

# ---------------------------
# ADMIN: LOGIN LOGS
# ---------------------------
@app.route("/admin/login-logs")
def login_logs():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM login_logs ORDER BY login_time DESC")
    logs = cursor.fetchall()
    conn.close()

    return render_template("admin_login_logs.html", logs=logs)

# ---------------------------
# ADMIN: CRACK STATISTICS
# ---------------------------
@app.route("/admin/crack-stats")
def crack_stats():
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM crack_stats ORDER BY date DESC")
    stats = cursor.fetchall()
    conn.close()

    return render_template("admin_crack_stats.html", stats=stats)

# ---------------------------
# PASSWORD GENERATOR
# ---------------------------
@app.route("/password-generator", methods=["GET", "POST"])
def password_generator():
    log_activity("Password Generator", "opened")
    password = None
    if request.method == "POST":
        length_input = request.form.get("length")
        length = int(length_input) if length_input and length_input.isdigit() else 12
        length = max(6, min(length, 24))

        characters = string.ascii_letters + string.digits + "@#$%^&*"
        password = ''.join(random.SystemRandom().choice(characters) for _ in range(length))
        log_activity("Password Generator", "generated")

    return render_template("password_generator.html", password=password)
# ---------------------------
# PASSWORD STRENGTH
# ---------------------------
@app.route("/password-strength", methods=["GET", "POST"])
def password_strength():
    log_activity("Password Strength", "opened")
    strength = None
    score = 0

    if request.method == "POST":
        password = request.form["password"]
        length = len(password)

        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if re.search(r"[A-Z]", password):
            score += 1
        if re.search(r"[a-z]", password):
            score += 1
        if re.search(r"[0-9]", password):
            score += 1
        if re.search(r"[@#$%^&+=!]", password):
            score += 1

        if score <= 2:
            strength = "Weak"
        elif score <= 4:
            strength = "Moderate"
        elif score <= 5:
            strength = "Strong"
        else:
            strength = "Very Strong"
        log_activity("Password Strength", "analyzed")

    return render_template("password_strength.html", strength=strength, score=score)

# ---------------------------
# PERSONAL INFO PASSWORD RISK (DEFENSIVE)
# ---------------------------
@app.route("/password-risk", methods=["GET", "POST"])
def password_risk():
    log_activity("Password Risk", "opened")
    submitted = False
    filled_fields = []

    if request.method == "POST":
        submitted = True
        field_labels = {
            "pet_name": "Pet name",
            "institute_name": "Institute/School name",
            "individual_name": "Individual name",
            "father_name": "Father name",
            "mother_name": "Mother name",
            "children_names": "Children names",
            "vehicle_number": "Vehicle number",
            "mobile_number": "Mobile number",
            "dob": "Date of birth",
            "more_details": "More details",
        }

        for field_name, label in field_labels.items():
            value = (request.form.get(field_name) or "").strip()
            if value:
                filled_fields.append(label)
        log_activity("Password Risk", "submitted")

    return render_template("password_risk.html", submitted=submitted, filled_fields=filled_fields)

# ---------------------------
# BULK SECURE PASSWORD LIST (DEFENSIVE)
# ---------------------------
@app.route("/bulk-password-generator", methods=["GET", "POST"])
def bulk_password_generator():
    log_activity("Bulk Password Generator", "opened")
    if request.method == "POST":
        count_input = (request.form.get("count") or "").strip()
        length_input = (request.form.get("length") or "").strip()

        try:
            count = int(count_input)
        except ValueError:
            count = 1000

        try:
            length = int(length_input)
        except ValueError:
            length = 16

        count = max(1, min(count, 24000))
        length = max(6, min(length, 24))

        use_lower = request.form.get("lower") == "on"
        use_upper = request.form.get("upper") == "on"
        use_digits = request.form.get("digits") == "on"
        use_symbols = request.form.get("symbols") == "on"

        characters = ""
        if use_lower:
            characters += string.ascii_lowercase
        if use_upper:
            characters += string.ascii_uppercase
        if use_digits:
            characters += string.digits
        if use_symbols:
            characters += "@#$%^&*"

        if not characters:
            log_activity("Bulk Password Generator", "failed")
            flash("Select at least one character set.")
            return redirect(url_for("bulk_password_generator"))

        rng = random.SystemRandom()
        lines = ["".join(rng.choice(characters) for _ in range(length)) for _ in range(count)]
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        log_activity("Bulk Password Generator", "generated")

        return send_file(
            io.BytesIO(payload),
            as_attachment=True,
            download_name=f"wordlist_{count}.txt",
            mimetype="text/plain; charset=utf-8",
        )

    return render_template("bulk_password_generator.html")

# ---------------------------
# WORDLIST CREATOR (GENERAL PURPOSE)
# ---------------------------
@app.route("/wordlist-creator",methods=["GET","POST"])
def wordlist_creator():
    log_activity("Wordlist Creator", "opened")

    if request.method=="POST":

        raw=request.form.get("words","").strip()

        if not raw:
            log_activity("Wordlist Creator", "failed")
            flash("Enter some words")
            return redirect(url_for("wordlist_creator"))

        words=[w.strip() for w in re.split(r"[,\n\t; ]+",raw) if w]

        max_lines=int(request.form.get("max_lines",24000))
        max_lines=max(1,min(max_lines,24000))

        rng=random.SystemRandom()

        wordlist=[]

        while len(wordlist)<max_lines:

            w1=rng.choice(words)
            w2=rng.choice(words)

            # random number strings
            short_numbers=str(rng.randint(10,999))
            medium_numbers=str(rng.randint(1000,9999))
            long_numbers="".join(rng.choice(string.digits) for _ in range(rng.randint(6,10)))

            # random year
            year=str(rng.randint(1980,2030))

            pattern=rng.choice([

                f"{w1}@{short_numbers}",
                f"{w1}@{medium_numbers}",
                f"{w1}@{long_numbers}",

                f"{w1}@{year}",

                f"{w1}@{w2}",
                f"{w2}@{w1}",

                f"{w1}@{w2}@{short_numbers}",
                f"{w1}@{w2}@{year}",

                f"{w1}@{year}@{w2}",

                f"{w1}@{long_numbers}@{w2}",

                f"{w1}@{short_numbers}@{w2}",

                f"{w1}{w2}@{year}",
                f"{w1}{w2}@{long_numbers}",

                f"{w1}@{w2}{year}"

            ])

            wordlist.append(pattern)

        payload="\n".join(wordlist).encode()
        log_activity("Wordlist Creator", "generated")

        return send_file(
            io.BytesIO(payload),
            as_attachment=True,
            download_name="generated_wordlist.txt",
            mimetype="text/plain"
        )

    return render_template("wordlist_creator.html")
# ---------------------------
# HASH GENERATOR
# ---------------------------

@app.route("/hash-generator", methods=["GET", "POST"])
def hash_generator():
    log_activity("Hash Generator", "opened")
    generated_hash = None
    algorithm_used = None

    if request.method == "POST":
        text = request.form["text"]
        algorithm = request.form["algorithm"]
        algorithm_used = algorithm.upper()

        if algorithm == "md5":
            generated_hash = hashlib.md5(text.encode()).hexdigest()
        elif algorithm == "sha1":
            generated_hash = hashlib.sha1(text.encode()).hexdigest()
        elif algorithm == "sha256":
            generated_hash = hashlib.sha256(text.encode()).hexdigest()
        log_activity("Hash Generator", "generated")

    return render_template("hash_generator.html",
                           generated_hash=generated_hash,
                           algorithm_used=algorithm_used)

# ---------------------------
# HASH CRACKER + TRACKING
# ---------------------------
crack_status = {
    "running": False,
    "progress": 0,
    "attempts": 0,
    "found": None,
    "algorithm": None
}

def detect_hash_algorithm(hash_value):
    if len(hash_value) == 32:
        return "MD5"
    elif len(hash_value) == 40:
        return "SHA1"
    elif len(hash_value) == 64:
        return "SHA256"
    return None

def crack_hash(target_hash, wordlist_path, username):
    crack_status["running"] = True
    crack_status["progress"] = 0
    crack_status["attempts"] = 0
    crack_status["found"] = None
    algorithm = detect_hash_algorithm(target_hash)
    crack_status["algorithm"] = algorithm

    with open(wordlist_path, "r", errors="ignore") as file:
        words = file.readlines()
    total_words = max(1, len(words))

    for word in words:
        word = word.strip()
        crack_status["attempts"] += 1

        hashed = None
        if algorithm == "MD5":
            hashed = hashlib.md5(word.encode()).hexdigest()
        elif algorithm == "SHA1":
            hashed = hashlib.sha1(word.encode()).hexdigest()
        elif algorithm == "SHA256":
            hashed = hashlib.sha256(word.encode()).hexdigest()

        if hashed == target_hash:
            crack_status["found"] = word
            crack_status["progress"] = 100
            break

        crack_status["progress"] = int((crack_status["attempts"] / total_words) * 100)

    # Save stats
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO crack_stats (username, hash_type, attempts, result, date)
        VALUES (?, ?, ?, ?, ?)
    """, (
        username,
        algorithm,
        crack_status["attempts"],
        crack_status["found"] if crack_status["found"] else "Not Found",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()
    conn.close()
    crack_status["progress"] = 100
    crack_status["running"] = False

@app.route("/hash-cracker", methods=["GET", "POST"])
def hash_cracker():
    log_activity("Hash Cracker", "opened")
    if request.method == "POST":
        target_hash = request.form["hash"].strip().lower()
        file = request.files.get("wordlist")
        filepath = "wordlist.txt"
        if file:
            os.makedirs("uploads", exist_ok=True)
            filepath = os.path.join("uploads", file.filename)
            file.save(filepath)

        thread = threading.Thread(target=crack_hash, args=(target_hash, filepath, session["username"]))
        thread.start()
        log_activity("Hash Cracker", "started")

    return render_template("hash_cracker.html")

@app.route("/crack-status")
def crack_status_route():
    return jsonify(crack_status)

# ---------------------------
# RUN
# ---------------------------
if __name__ == "__main__":
    app.run(debug=True)
