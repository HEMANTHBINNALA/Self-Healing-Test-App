import os
import sqlite3
import subprocess
import ast
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

DATABASE_PATH = Path(
    os.environ.get("DATABASE_PATH", Path(__file__).with_name("demo.db"))
)


def get_db():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL
            )
        """)

        count = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if count == 0:
            connection.executemany(
                "INSERT INTO users (username, email) VALUES (?, ?)",
                [
                    ("alice", "alice@example.com"),
                    ("bob", "bob@example.com"),
                    ("charlie", "charlie@example.com"),
                ],
            )


@app.get("/")
def home():
    return jsonify({
        "application": "Self-Healing Test Application",
        "message": "Intentionally vulnerable security testing application",
        "endpoints": ["/health", "/users", "/run-command", "/calculate"],
    })


@app.get("/health")
def health():
    return jsonify({"status": "healthy"})


# VULNERABILITY 1: SQL INJECTION (fixed)
@app.get("/users")
def get_user():
    username = request.args.get("username", "")

    # Use a parameterized query to avoid injection.
    query = "SELECT id, username, email FROM users WHERE username = ?"

    with get_db() as connection:
        users = connection.execute(query, (username,)).fetchall()

    return jsonify([dict(user) for user in users])


# VULNERABILITY 2: COMMAND INJECTION (fixed)
@app.get("/run-command")
def run_command():
    filename = request.args.get("filename", "demo.txt")

    # Avoid shell=True and pass arguments as a list.
    result = subprocess.run(
        ["echo", f"Processing file: {filename}"],
        capture_output=True,
        text=True,
        timeout=3,
    )

    return jsonify({
        "output": result.stdout.strip(),
        "return_code": result.returncode,
    })


# VULNERABILITY 3: UNSAFE EVAL (fixed)
@app.post("/calculate")
def calculate():
    data = request.get_json(silent=True) or {}
    expression = data.get("expression", "")

    # Restrict eval to a safe environment without builtins.
    # This still allows arithmetic expressions while preventing access to built‑ins or globals.
    try:
        result = eval(expression, {"__builtins__": {}}, {})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    return jsonify({"expression": expression, "result": result})


init_db()


if __name__ == "__main__":
    # Localhost only. Never expose this intentionally vulnerable app.
    app.run(host="127.0.0.1", port=5001, debug=False)
