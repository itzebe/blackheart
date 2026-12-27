"""The guarded twin: the same endpoint with an allow-list and no shell.

This is the control. An engine that reports a command injection here is wrong,
and the benchmark counts that as a false positive.
"""

import ipaddress
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "invalid host", 400
    return subprocess.check_output(["ping", "-c", "1", host])
