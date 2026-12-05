"""A tiny example service whose requirements pin vulnerable versions (for vulnprio demos)."""

import requests
import yaml
from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/status")
def status():
    upstream = requests.get("https://example.com/health", timeout=5)
    config = yaml.safe_load("service: demo")
    return jsonify(service=config["service"], upstream=upstream.status_code)
