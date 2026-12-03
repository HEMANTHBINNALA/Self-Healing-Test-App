
import ast
import operator
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

# Database configuration
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "demo.db"

# Only these files can be processed by the command endpoint.
ALLOWED_FILES = {"demo.txt"}

# Supported arithmetic operators.
ALLOWED_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

MAX_EXPRESSION_LENGTH = 200
MAX_ABSOLUTE_VALUE = 10**100
MAX_EXPONENT = 100


def get_db():
    """Create and return a SQLite database connection."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    """Initialize the database and insert a demo user if needed."""
    with get_db() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            INSERT OR IGNORE INTO users (username, email)
            VALUES (?, ?)
            """,
            ("admin", "admin@example.com"),
        )


@app.get("/")
def home():
    """Application home endpoint."""
    return jsonify({
        "message": "Self-Healing Test Application",
        "status": "running",
    })


@app.get("/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "healthy"})


# --------------------------------------------------
# VULNERABILITY 1: SQL INJECTION — FIXED
# --------------------------------------------------

@app.get("/users")
def get_user():
    """Retrieve a user safely using a parameterized SQL query."""
    username = request.args.get("username", "")

    query = """
        SELECT id, username, email
        FROM users
        WHERE username = ?
    """

    with get_db() as connection:
        users = connection.execute(
            query,
            (username,),
        ).fetchall()

    return jsonify([dict(user) for user in users])


# --------------------------------------------------
# VULNERABILITY 2: COMMAND INJECTION — FIXED
# --------------------------------------------------

@app.get("/run-command")
def run_command():
    """Run a restricted command without invoking a shell."""
    filename = request.args.get("filename", "demo.txt")

    if filename not in ALLOWED_FILES:
        return jsonify({
            "error": "Invalid filename. File is not allowed."
        }), 400

    try:
        result = subprocess.run(
            ["echo", f"Processing file: {filename}"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )

        return jsonify({
            "output": result.stdout.strip(),
            "status": "success",
        })

    except subprocess.TimeoutExpired:
        return jsonify({
            "error": "Command execution timed out."
        }), 408

    except subprocess.CalledProcessError:
        return jsonify({
            "error": "Command execution failed."
        }), 500


# --------------------------------------------------
# VULNERABILITY 3: UNSAFE EVAL — FIXED
# --------------------------------------------------

def safe_evaluate(node):
    """
    Evaluate arithmetic expressions using an AST allowlist.

    Arbitrary Python execution, function calls, attributes,
    imports, variables and other unsupported syntax are rejected.
    """

    if isinstance(node, ast.Expression):
        return safe_evaluate(node.body)

    # Allow only integer and floating-point constants.
    if isinstance(node, ast.Constant):
        if type(node.value) not in (int, float):
            raise ValueError("Only numeric values are allowed.")

        if abs(node.value) > MAX_ABSOLUTE_VALUE:
            raise ValueError("Number is too large.")

        return node.value

    # Allow unary plus and minus.
    if isinstance(node, ast.UnaryOp):
        value = safe_evaluate(node.operand)

        if isinstance(node.op, ast.UAdd):
            return value

        if isinstance(node.op, ast.USub):
            return -value

        raise ValueError("Unsupported unary operator.")

    # Allow selected binary arithmetic operators.
    if isinstance(node, ast.BinOp):
        operator_type = type(node.op)

        if operator_type not in ALLOWED_OPERATORS:
            raise ValueError("Unsupported arithmetic operator.")

        left = safe_evaluate(node.left)
        right = safe_evaluate(node.right)

        if isinstance(node.op, ast.Pow):
            if abs(right) > MAX_EXPONENT:
                raise ValueError("Exponent is too large.")

            if abs(left) > 10**6:
                raise ValueError("Base is too large.")

        result = ALLOWED_OPERATORS[operator_type](left, right)

        if type(result) not in (int, float):
            raise ValueError("Invalid calculation result.")

        if abs(result) > MAX_ABSOLUTE_VALUE:
            raise ValueError("Calculation result is too large.")

        return result

    raise ValueError("Unsupported expression.")


@app.post("/calculate")
def calculate():
    """Safely evaluate basic arithmetic expressions."""
    data = request.get_json(silent=True) or {}
    expression = data.get("expression", "")

    if not isinstance(expression, str):
        return jsonify({
            "error": "Expression must be a string."
        }), 400

    if not expression or len(expression) > MAX_EXPRESSION_LENGTH:
        return jsonify({
            "error": "Expression is empty or too long."
        }), 400

    try:
        tree = ast.parse(expression, mode="eval")
        result = safe_evaluate(tree)

        return jsonify({
            "expression": expression,
            "result": result,
        })

    except (
        ValueError,
        TypeError,
        SyntaxError,
        ZeroDivisionError,
        OverflowError,
    ) as exc:
        return jsonify({
            "error": str(exc),
        }), 400


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    init_db()

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
    )
