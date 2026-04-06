"""
The Gotham Sentinel — Stage C (UTC + Template Patch)
Single-file Flask app with:
- Registration/Login (bcrypt salted hashing)
- Tools: Secure Password, Domain→IP, SHA-256 Hash, Port Scan (1–1024), /24 Network Scan
- SQLite (WAL + timeout) and timezone-aware logs
- CSS wrapped in {% raw %}...{% endraw %} to avoid Jinja parsing braces
- No external templates required


Ethics: Only scan hosts/networks you own or have explicit permission to test.
"""


from flask import Flask, request, redirect, url_for, session, render_template_string
import sqlite3
import bcrypt
import socket
import hashlib
import secrets
import threading
from datetime import datetime, timezone
from typing import List


app = Flask(__name__)
# For local dev; in production, set a persistent secret via env var or config file
app.secret_key = secrets.token_hex(16)
DB_FILE = "batcomputer.db"


# ---------------------- DB helpers (WAL + timeout) ---------------------- #
def get_conn():
   conn = sqlite3.connect(DB_FILE, timeout=10, check_same_thread=False)
   conn.execute("PRAGMA journal_mode=WAL;")
   conn.row_factory = sqlite3.Row
   return conn


def init_db():
   with get_conn() as conn:
       cur = conn.cursor()
       cur.execute("""
           CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT UNIQUE NOT NULL,
               password_hash BLOB NOT NULL
           )
       """)
       cur.execute("""
           CREATE TABLE IF NOT EXISTS logs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT NOT NULL,
               tool TEXT NOT NULL,
               details TEXT,
               timestamp TEXT NOT NULL
           )
       """)
       conn.commit()


def log_action(username: str, tool: str, details: str):
   # Never log secrets like raw passwords
   with get_conn() as conn:
       cur = conn.cursor()
       ts = datetime.now(timezone.utc).isoformat()  # timezone-aware UTC
       cur.execute(
           "INSERT INTO logs (username, tool, details, timestamp) VALUES (?,?,?,?)",
           (username, tool, details, ts),
       )
       conn.commit()


# ---------------------- HTML shell (CSS wrapped in raw) ---------------------- #
BASE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>🛡️ The Gotham Sentinel</title>
<style>
{% raw %}
 body { font-family: system-ui, Arial; margin: 24px; background:#0b0f14; color:#e6eef6; }
 a { color:#6ee7b7; text-decoration:none; }
 .wrap { max-width: 900px; margin: 0 auto; }
 .card { background:#0f1720; border-radius:12px; padding:16px; margin:12px 0; box-shadow:0 2px 10px rgba(0,0,0,.5); }
 input, button { padding:8px 10px; border:none; border-radius:6px; }
 input[type=text], input[type=password], input[type=number] { width: 320px; max-width: 90%; }
 button { background:#6ee7b7; color:#081018; cursor:pointer; }
 .danger { color:#ff6b6b; }
 .success { color:#7ee787; }
 .muted { color:#9aa7b2; }
 ul.logs { list-style: none; padding-left: 0; }
 ul.logs li { border-bottom:1px solid #14202a; padding:6px 0; }
 code { background:#111827; padding:2px 6px; border-radius:6px; }
 .small { font-size: 0.9em; }
{% endraw %}
</style>
</head>
<body>
<div class="wrap">
 <div class="card" style="display:flex; align-items:center; justify-content:space-between;">
   <div>
     <h1 style="margin:0;">🛡️ The Gotham Sentinel</h1>
     <div class="muted small">Ethical use only. Scan only with permission.</div>
   </div>
   <div>
     {% if username %}
       <span>Logged in as <strong>{{username}}</strong> • </span>
       <a href="{{ url_for('dashboard') }}">Dashboard</a> •
       <a href="{{ url_for('view_logs') }}">Logs</a> •
       <a href="{{ url_for('logout') }}">Logout</a>
     {% else %}
       <a href="{{ url_for('login') }}">Login</a> •
       <a href="{{ url_for('register') }}">Register</a>
     {% endif %}
   </div>
 </div>


 <div class="card">
   {{ body|safe }}
 </div>


 <div class="muted" style="text-align:center; margin-top:10px;">
   © The Gotham Sentinel — for authorized defensive testing and training only.
 </div>
</div>
</body>
</html>
"""


def page(username, body_html):
   return render_template_string(BASE, username=username, body=body_html)


# ---------------------- Auth ---------------------- #
REGISTER_FORM = """
<h2>Create account</h2>
<form method="post">
 <p><label>Username<br><input name="username" required></label></p>
 <p><label>Password<br><input name="password" type="password" required></label></p>
 <p><button type="submit">Register</button></p>
 <p><a href="/login">Already have an account? Login</a></p>
</form>
"""


LOGIN_FORM = """
<h2>Login</h2>
<form method="post">
 <p><label>Username<br><input name="username" required></label></p>
 <p><label>Password<br><input name="password" type="password" required></label></p>
 <p><button type="submit">Login</button></p>
 <p><a href="/register">Create account</a></p>
</form>
"""


@app.route("/register", methods=["GET","POST"])
def register():
   if request.method == "POST":
       username = request.form.get("username","").strip()
       password = request.form.get("password","")
       if not username or not password:
           return page(None, "<p class='danger'>Username and password are required.</p>"+REGISTER_FORM)
       hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
       try:
           with get_conn() as conn:
               cur = conn.cursor()
               cur.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", (username, hashed))
               conn.commit()
           log_action(username, "REGISTER", "User registered")
           return redirect(url_for("login"))
       except sqlite3.IntegrityError:
           return page(None, "<p class='danger'>Username already exists.</p>"+REGISTER_FORM)
   return page(None, REGISTER_FORM)


@app.route("/", methods=["GET","POST"])
@app.route("/login", methods=["GET","POST"])
def login():
   if request.method == "POST":
       username = request.form.get("username","").strip()
       password = request.form.get("password","")
       with get_conn() as conn:
           cur = conn.cursor()
           cur.execute("SELECT password_hash FROM users WHERE username=?", (username,))
           row = cur.fetchone()
       if row and bcrypt.checkpw(password.encode(), bytes(row["password_hash"])):
           session["username"] = username
           log_action(username, "LOGIN", "User logged in")
           return redirect(url_for("dashboard"))
       return page(None, "<p class='danger'>Invalid username or password.</p>"+LOGIN_FORM)
   return page(None, LOGIN_FORM)


@app.route("/logout")
def logout():
   user = session.get("username")
   if user:
       log_action(user, "LOGOUT", "User logged out")
   session.pop("username", None)
   return redirect(url_for("login"))


# ---------------------- Dashboard ---------------------- #
@app.route("/dashboard")
def dashboard():
   if "username" not in session:
       return redirect(url_for("login"))
   body = f"""
   <h2>Welcome, {session['username']}</h2>
   <p>Select your tool:</p>
   <ul>
     <li><a href="{url_for('tool_password')}">Generate Secure Password</a></li>
     <li><a href="{url_for('tool_domain_ip')}">Domain → IP</a></li>
     <li><a href="{url_for('tool_hash_text')}">Hash Text (SHA-256)</a></li>
     <li><a href="{url_for('tool_scan_ports')}">Open Port Scanner (1–1024)</a></li>
     <li><a href="{url_for('tool_network_scan')}">/24 Network Scan</a></li>
     <li><a href="{url_for('view_logs')}">View Audit Log</a></li>
   </ul>
   """
   return page(session["username"], body)


# ---------------------- Tool: Secure Password ---------------------- #
@app.route("/tool/password", methods=["GET","POST"])
def tool_password():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       length_str = request.form.get("length","16")
       try:
           length = max(8, min(64, int(length_str)))
       except ValueError:
           length = 16
       alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?/|"
       password = "".join(secrets.choice(alphabet) for _ in range(length))
       log_action(session["username"], "Generate Password", f"length={length}")
       body = f"<h2>Generated Password</h2><p class='success'><code>{password}</code></p><p class='muted'>Shown once. Not stored in logs.</p>"
       return page(session["username"], body)
   form = """
   <h2>Generate Secure Password</h2>
   <form method="post">
     <label>Length (8–64)<br><input type="number" name="length" value="16" min="8" max="64"></label>
     <p><button type="submit">Generate</button></p>
   </form>
   """
   return page(session["username"], form)


# ---------------------- Tool: Domain → IP ---------------------- #
DOMAIN_FORM = """
<h2>Domain → IP</h2>
<form method="post">
 <label>Domain<br><input name="domain" placeholder="example.com" required></label>
 <p><button type="submit">Lookup</button></p>
</form>
"""


@app.route("/tool/domain", methods=["GET","POST"])
def tool_domain_ip():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       domain = request.form.get("domain","").strip()
       if not domain:
           return page(session["username"], "<p class='danger'>Please enter a domain.</p>"+DOMAIN_FORM)
       try:
           ip_addr = socket.gethostbyname(domain)
           log_action(session["username"], "Domain→IP", f"{domain} → {ip_addr}")
           return page(session["username"], f"<h2>Domain Lookup</h2><p class='success'><code>{domain}</code> resolves to <code>{ip_addr}</code></p>")
       except socket.gaierror:
           log_action(session["username"], "Domain→IP", f"Failed to resolve {domain}")
           return page(session["username"], f"<h2>Domain Lookup</h2><p class='danger'>Could not resolve: <code>{domain}</code></p>")
   return page(session["username"], DOMAIN_FORM)


# ---------------------- Tool: Hash Text (SHA-256) ---------------------- #
HASH_FORM = """
<h2>Hash Text (SHA-256)</h2>
<form method="post">
 <label>Text<br><input name="text" required></label>
 <p><button type="submit">Hash</button></p>
</form>
"""


@app.route("/tool/hash", methods=["GET","POST"])
def tool_hash_text():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       text = request.form.get("text","")
       if text == "":
           return page(session["username"], "<p class='danger'>Text cannot be empty.</p>"+HASH_FORM)
       digest = hashlib.sha256(text.encode()).hexdigest()
       log_action(session["username"], "SHA-256", "hash produced")
       return page(session["username"], f"<h2>SHA-256 Hash</h2><p class='success'><code>{digest}</code></p>")
   return page(session["username"], HASH_FORM)


# ---------------------- Tool: Open Port Scanner (1–1024) ---------------------- #
PORT_SCAN_FORM = """
<h2>Open Port Scanner (1–1024)</h2>
<form method="post">
 <label>Target IP or domain<br><input name="target" placeholder="192.168.1.10 or example.com" required></label>
 <p class="muted">Scans TCP ports 1–1024 using threaded connect checks. Use only with permission.</p>
 <p><button type="submit">Scan</button></p>
</form>
"""


@app.route("/tool/scan_ports", methods=["GET","POST"])
def tool_scan_ports():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       host = request.form.get("target","").strip()
       if not host:
           return page(session["username"], "<p class='danger'>Please enter a target IP or domain.</p>"+PORT_SCAN_FORM)


       # Resolve first for consistency
       try:
           target_ip = socket.gethostbyname(host)
       except socket.gaierror:
           return page(session["username"], f"<p class='danger'>Invalid host: <code>{host}</code></p>"+PORT_SCAN_FORM)


       open_ports: List[int] = []
       lock = threading.Lock()


       def check_port(port: int):
           try:
               with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                   s.settimeout(0.4)
                   result = s.connect_ex((target_ip, port))
                   if result == 0:
                       with lock:
                           open_ports.append(port)
           except (OSError, socket.error):
               # ignore individual port errors
               pass


       threads = []
       for port in range(1, 1025):
           t = threading.Thread(target=check_port, args=(port,), daemon=True)
           threads.append(t)
           t.start()
       for t in threads:
           t.join()


       open_ports.sort()
       log_action(session["username"], "Port Scan", f"{target_ip} open={open_ports}")
       pretty = ", ".join(str(p) for p in open_ports) if open_ports else "None found on 1–1024"
       body = f"<h2>Open Ports for <code>{host}</code> (<code>{target_ip}</code>)</h2><p class='success'>{pretty}</p>"
       return page(session["username"], body)


   return page(session["username"], PORT_SCAN_FORM)


# ---------------------- Tool: /24 Network Scan (quick TCP probe 80/443) ---------------------- #
NET_SCAN_FORM = """
<h2>/24 Network Scan</h2>
<form method="post">
 <label>Subnet (must end with a dot)<br><input name="subnet" placeholder="192.168.1." required></label>
 <p class="muted">Probes 192.168.1.1–254 on ports 80/443 (quick TCP). Use only with permission.</p>
 <p><button type="submit">Scan</button></p>
</form>
"""


@app.route("/tool/network_scan", methods=["GET","POST"])
def tool_network_scan():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       subnet = request.form.get("subnet","").strip()
       if not subnet.endswith("."):
           return page(session["username"], "<p class='danger'>Enter a subnet ending with a dot, e.g., <code>192.168.1.</code></p>"+NET_SCAN_FORM)


       live: List[str] = []
       lock = threading.Lock()


       def probe(ip_addr: str):
           # Quick TCP connect to 80 then 443
           found = False
           for p in (80, 443):
               try:
                   with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                       s.settimeout(0.2)
                       if s.connect_ex((ip_addr, p)) == 0:
                           found = True
                           break
               except (OSError, socket.error):
                   continue
           if found:
               with lock:
                   live.append(ip_addr)


       threads = []
       for i in range(1, 255):
           ip_addr = f"{subnet}{i}"
           t = threading.Thread(target=probe, args=(ip_addr,), daemon=True)
           threads.append(t)
           t.start()
       for t in threads:
           t.join()


       live.sort(key=lambda x: tuple(int(n) for n in x.split(".")))
       log_action(session["username"], "Network Scan", f"{subnet}0/24 live={len(live)}")
       body = f"<h2>Live Hosts in <code>{subnet}0/24</code></h2><p class='success'>{live if live else 'None detected via quick TCP probe to 80/443'}</p><p class='muted'>Quick probe; not all hosts will respond.</p>"
       return page(session["username"], body)


   return page(session["username"], NET_SCAN_FORM)


# ---------------------- Audit log ---------------------- #
@app.route("/logs")
def view_logs():
   if "username" not in session:
       return redirect(url_for("login"))
   with get_conn() as conn:
       cur = conn.cursor()
       rows = cur.execute("SELECT username, tool, details, timestamp FROM logs ORDER BY id DESC LIMIT 200").fetchall()
   items = "".join(
       f"<li><b>{r['username']}</b> • <i>{r['tool']}</i> • {r['details']} • <span class='muted'>{r['timestamp']}</span></li>"
       for r in rows
   )
   return page(session["username"], f"<h2>Audit Log (most recent 200)</h2><ul class='logs'>{items or '<li>No activity yet.</li>'}</ul>")


# ---------------------- Run ---------------------- #
if __name__ == "__main__":
   init_db()
   print("The Gotham Sentinel is live at http://127.0.0.1:5001")
   app.run(host="127.0.0.1", port=5001, debug=False)

