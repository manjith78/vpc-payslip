import os, hmac, hashlib, time
from pathlib import Path
import psycopg
from psycopg.types.json import Jsonb
from flask import Flask, request, jsonify, redirect, make_response, send_file

app = Flask(__name__)
T = Path(__file__).resolve().parent.parent / "templates"

def token():
    pw = os.environ.get("APP_PASSWORD", "")
    return hmac.new(pw.encode(), b"payslip-session", hashlib.sha256).hexdigest() if pw else ""

def authed():
    t = token()
    return bool(t) and hmac.compare_digest(request.cookies.get("s", ""), t)

def db():
    con = psycopg.connect(os.environ["DATABASE_URL"])
    con.execute("CREATE TABLE IF NOT EXISTS payslips (key text PRIMARY KEY, data jsonb NOT NULL, saved_at timestamptz DEFAULT now())")
    con.execute("CREATE TABLE IF NOT EXISTS employees (employee_id text PRIMARY KEY, name text NOT NULL, created_at timestamptz DEFAULT now())")
    return con

@app.before_request
def guard():
    if request.path.startswith("/api/") and not authed():
        return jsonify(error="login required"), 401

@app.get("/")
def home():
    if not authed():
        return redirect("/login")
    return (T / "index.html").read_text(encoding="utf-8")

@app.get("/logo")
def logo():
    for f in sorted(T.glob("vpc-logo.*")):
        return send_file(f, max_age=3600)
    return "", 404

@app.get("/login")
def login_page():
    if authed():
        return redirect("/")
    err = '<p class="e">Wrong password.</p>' if request.args.get("e") else ""
    return (T / "login.html").read_text(encoding="utf-8").replace("{{ERR}}", err)

@app.post("/login")
def login():
    want = os.environ.get("APP_PASSWORD", "")
    got = request.form.get("password", "")
    if not want or not hmac.compare_digest(got.encode(), want.encode()):
        time.sleep(1)
        return redirect("/login?e=1")
    r = make_response(redirect("/"))
    r.set_cookie("s", token(), max_age=43200, httponly=True, secure=True, samesite="Strict")
    return r

@app.get("/logout")
def logout():
    r = make_response(redirect("/login"))
    r.delete_cookie("s")
    return r

@app.get("/api/slips")
def list_slips():
    with db() as con:
        rows = con.execute("SELECT key, data FROM payslips").fetchall()
    return jsonify([{"key": k, "data": d} for k, d in rows])

@app.put("/api/slips/<key>")
def save_slip(key):
    with db() as con:
        con.execute("INSERT INTO payslips (key, data) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, saved_at = now()", (key, Jsonb(request.get_json())))
    return jsonify(ok=True)

@app.delete("/api/slips/<key>")
def delete_slip(key):
    with db() as con:
        con.execute("DELETE FROM payslips WHERE key = %s", (key,))
    return jsonify(ok=True)

@app.get("/api/employees")
def list_employees():
    with db() as con:
        rows = con.execute("SELECT employee_id, name FROM employees ORDER BY name, employee_id").fetchall()
    return jsonify([{"id": employee_id, "name": name} for employee_id, name in rows])

@app.put("/api/employees/<employee_id>")
def save_employee(employee_id):
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()
    employee_id = str(employee_id).strip()
    if not employee_id or not name:
        return jsonify(error="Employee ID and name are required"), 400
    with db() as con:
        con.execute("INSERT INTO employees (employee_id, name) VALUES (%s, %s) ON CONFLICT (employee_id) DO UPDATE SET name = EXCLUDED.name, created_at = employees.created_at", (employee_id, name))
    return jsonify(ok=True)

@app.delete("/api/employees/<employee_id>")
def delete_employee(employee_id):
    with db() as con:
        con.execute("DELETE FROM employees WHERE employee_id = %s", (employee_id,))
    return jsonify(ok=True)
