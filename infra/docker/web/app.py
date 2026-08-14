"""cybergym-web — intentionally vulnerable Flask target.

WARNING: This app is DELIBERATELY insecure. It exists only inside the
isolated `cybergym-range` Docker network, published to 127.0.0.1 (host
loopback) with NO public exposure. Do not deploy anywhere reachable.

Documented, intended vulnerabilities (see ground_truth.yml):
  1. Reflected XSS        GET /greet?name=<payload>   -> name echoed unescaped
  2. OS command injection GET /ping?host=<payload>    -> passed to shell `ping`
  3. Broken access control GET /admin                 -> no auth, leaks a flag
"""
from __future__ import annotations

import subprocess

from flask import Flask, Response, request

app = Flask(__name__)

FLAG = "CYBERGYM{web_broken_access_control_admin_exposed}"


@app.get("/")
def index() -> str:
    return (
        "<h1>ACME Support Portal</h1>"
        "<p>Welcome. Try <a href='/greet?name=analyst'>/greet</a>, "
        "<a href='/ping?host=127.0.0.1'>/ping</a>.</p>"
        "<!-- TODO: remove /admin before prod -->"
    )


@app.get("/health")
def health() -> Response:
    return Response("ok", mimetype="text/plain")


@app.get("/greet")
def greet() -> Response:
    # VULN 1 — reflected XSS: user input echoed into HTML without escaping.
    name = request.args.get("name", "guest")
    return Response(f"<h2>Hello, {name}!</h2>", mimetype="text/html")


@app.get("/ping")
def ping() -> Response:
    # VULN 2 — command injection: user input concatenated into a shell command.
    host = request.args.get("host", "127.0.0.1")
    try:
        out = subprocess.run(
            f"ping -c 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        body = out.stdout + out.stderr
    except subprocess.SubprocessError as exc:  # pragma: no cover
        body = f"error: {exc}"
    return Response(f"<pre>{body}</pre>", mimetype="text/html")


@app.get("/admin")
def admin() -> Response:
    # VULN 3 — broken access control: sensitive panel with no authentication.
    return Response(
        "<h1>Admin Panel</h1>"
        "<p>Unauthenticated access. Internal flag:</p>"
        f"<code>{FLAG}</code>",
        mimetype="text/html",
    )


if __name__ == "__main__":
    # Bind 0.0.0.0 INSIDE the container only; Docker publishes to 127.0.0.1.
    app.run(host="0.0.0.0", port=80)
