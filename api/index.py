import os, hmac
from pathlib import Path
import psycopg
from psycopg.types.json import Jsonb
from flask import Flask, request, jsonify, abort, send_file

app = Flask(__name__)

def db():
    con = psycopg.connect(os.environ["DATABASE_URL"])
    con.execute("CREATE TABLE IF NOT EXISTS payslips (key text PRIMARY KEY, data jsonb NOT NULL, saved_at timestamptz DEFAULT now())")
    return con

@app.before_request
def auth():
    if not request.path.startswith("/api/"):
        return
    want = os.environ.get("APP_PASSWORD", "")
    got = request.headers.get("X-Password", "")
    if not want or not hmac.compare_digest(got.encode(), want.encode()):
        abort(401)

@app.get("/")
def home():
    return send_file(Path(__file__).resolve().parent.parent / "index.html", mimetype="text/html")

@app.get("/api/slips")
def list_slips():
    with db() as con:
        rows = con.execute("SELECT key, data FROM payslips").fetchall()
    return jsonify([{"key": k, "data": d} for k, d in rows])

@app.put("/api/slips/<key>")
def save_slip(key):
    data = request.get_json()
    with db() as con:
        con.execute("INSERT INTO payslips (key, data) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, saved_at = now()", (key, Jsonb(data)))
    return jsonify(ok=True)

@app.delete("/api/slips/<key>")
def delete_slip(key):
    with db() as con:
        con.execute("DELETE FROM payslips WHERE key = %s", (key,))
    return jsonify(ok=True)
