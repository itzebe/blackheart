"""A tool endpoint that shells out with a caller-supplied name (BENCH FIXTURE).

Written for BLACKHEART's engine benchmark: the defect is the classic
``subprocess`` call with ``shell=True`` over an unvalidated request field, so a
rule matcher and a semantic dataflow engine can both be measured on it.
"""

import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)
