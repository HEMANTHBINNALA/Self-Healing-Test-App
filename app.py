import os
import sqlite3
import subprocess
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


# VULNERABILITY 1: SQL INJECTION
@app.get("/users")
def get_user():
    username = request.args.get("username", "")

    # Intentionally vulnerable: SQL query uses string interpolation.
    query = (
        f"SELECT id, username, email FROM users "
        f"WHERE username = '{username}'"
    )

    with get_db() as connection:
        users = connection.execute(query).fetchall()

    return jsonify([dict(user) for user in users])


# VULNERABILITY 2: COMMAND INJECTION
@app.get("/run-command")
def run_command():
    filename = request.args.get("filename", "demo.txt")

    # Intentionally vulnerable: shell=True with user-controlled input.
    result = subprocess.run(
        f"echo Processing file: {filename}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=3,
    )

    return jsonify({
        "output": result.stdout.strip(),
        "return_code": result.returncode,
    })


# VULNERABILITY 3: UNSAFE EVAL
@app.post("/calculate")
def calculate():
    data = request.get_json(silent=True) or {}
    expression = data.get("expression", "")

    # Intentionally vulnerable: eval executes untrusted Python input.
    result = eval(expression)

    return jsonify({"expression": expression, "result": result})


init_db()


if __name__ == "__main__":
    # Localhost only. Never expose this intentionally vulnerable app.
    app.run(host="127.0.0.1", port=5001, debug=False)
