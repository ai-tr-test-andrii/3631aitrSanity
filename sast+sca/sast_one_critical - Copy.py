import subprocess
from flask import Flask, request, Response

app = Flask(__name__)


@app.after_request
def set_security_headers(response):
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain", "")
    # Use subprocess with a list argument and shell=False to prevent command injection.
    # Passing arguments as a list bypasses shell interpretation entirely, so metacharacters
    # such as ;, |, &&, $(), `` in `domain` are treated as literal nslookup arguments,
    # not as shell commands.
    result = subprocess.run(
        ["nslookup", domain],
        capture_output=True,
        text=True,
        shell=False,
    )
    return Response(result.stdout + result.stderr, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
