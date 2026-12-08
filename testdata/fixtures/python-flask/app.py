# DELIBERATELY VULNERABLE test fixture for Shipwise e2e tests. Do not copy, do not deploy.
import sqlite3

from flask import Flask, request

from settings import GITLAB_TOKEN

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # VULNERABLE (SQL injection): the request value is formatted into the SQL text.
    cursor.execute("SELECT id, name FROM users WHERE name = '%s'" % name)
    return {"users": [row[1] for row in cursor.fetchall()], "token_set": bool(GITLAB_TOKEN)}


if __name__ == "__main__":
    app.run()
