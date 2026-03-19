from flask import Flask, render_template, redirect, url_for, session, request
import sqlite3
from datetime import datetime
import random
import threading
import time

app = Flask(__name__)
app.secret_key = "super_secret_key_change_this"


# ---------------- DATABASE INIT ----------------
def init_db():

    conn = sqlite3.connect("ids.db")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            source_ip TEXT,
            attack_type TEXT,
            status TEXT
        )
    """)

    conn.commit()
    conn.close()


init_db()


# ---------------- RANDOM IP GENERATOR ----------------
def generate_random_ip():
    return f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"


# ---------------- HOME ----------------
@app.route("/")
def home():

    if "user" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        username = request.form.get("username")
        password = request.form.get("password")

        conn = sqlite3.connect("ids.db")
        c = conn.cursor()

        c.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username, password),
        )

        user = c.fetchone()
        conn.close()

        if user:

            session["user"] = username

            # Reset alerts when user logs in
            conn = sqlite3.connect("ids.db")
            c = conn.cursor()
            c.execute("DELETE FROM alerts")
            conn.commit()
            conn.close()

            return redirect(url_for("dashboard"))

        else:
            error = "Invalid username or password"

    return render_template("login.html", error=error)


# ---------------- REGISTER ----------------
@app.route("/register", methods=["GET", "POST"])
def register():

    error = None

    if request.method == "POST":

        username = request.form.get("username")
        password = request.form.get("password")

        if not username or not password:
            error = "Please fill all fields"

        else:
            try:

                conn = sqlite3.connect("ids.db")
                c = conn.cursor()

                c.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, password),
                )

                conn.commit()
                conn.close()

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                error = "Username already exists"

    return render_template("register.html", error=error)


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("ids.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # Latest alerts
    c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 20")
    alerts = c.fetchall()

    # Statistics
    c.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type='DoS'")
    dos = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type='Brute Force'")
    brute = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type='Port Scan'")
    port = c.fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        user=session["user"],
        alerts=alerts,
        total_alerts=total_alerts,
        dos=dos,
        brute=brute,
        port=port
    )


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect(url_for("login"))


# ---------------- DETECTION PAGE ----------------
@app.route("/detection", methods=["GET", "POST"])
def detection():

    if "user" not in session:
        return redirect(url_for("login"))

    result = None

    if request.method == "POST":

        land = int(request.form.get("land"))
        protocol = request.form.get("protocol_type")
        dst_bytes = int(request.form.get("dst_bytes"))
        flag = request.form.get("flag")
        duration = int(request.form.get("duration"))
        src_bytes = int(request.form.get("src_bytes"))
        wrong_fragment = int(request.form.get("wrong_fragment"))
        urgent = int(request.form.get("urgent"))
        hot = int(request.form.get("hot"))
        logged_in = int(request.form.get("logged_in"))

        # Simple IDS detection logic
        if wrong_fragment > 0 or urgent > 0:
            result = "Suspicious Attack"

        elif src_bytes > 10000:
            result = "Possible DoS Attack"

        elif hot > 3:
            result = "Brute Force Attempt"

        else:
            result = "Normal Traffic"

    return render_template("detection.html", result=result)


# ---------------- FAKE IDS ALERT GENERATOR ----------------
def generate_fake_alert():

    while True:

        conn = sqlite3.connect("ids.db")
        c = conn.cursor()

        ip = generate_random_ip()

        attack_types = ["DoS", "Brute Force", "Port Scan"]
        attack = random.choice(attack_types)

        status = random.choice(["Blocked", "Detected"])

        time_now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        c.execute("""
            INSERT INTO alerts (time, source_ip, attack_type, status)
            VALUES (?, ?, ?, ?)
        """, (time_now, ip, attack, status))

        conn.commit()
        conn.close()

        print(f"[IDS ALERT] {attack} from {ip}")

        time.sleep(5)


# ---------------- START IDS SIMULATOR THREAD ----------------
alert_thread = threading.Thread(target=generate_fake_alert)
alert_thread.daemon = True
alert_thread.start()


# ---------------- RUN APP ----------------
if __name__ == "__main__":
    app.run(debug=True)

