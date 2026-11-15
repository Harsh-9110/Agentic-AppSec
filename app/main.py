"""ASGI entry point. Required secrets are validated before serving."""

import logging

from app.api.application import create_app
from app.config import Settings

logging.basicConfig(level=logging.INFO, format="%(message)s")
app = create_app(Settings())
