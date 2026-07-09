"""ASGI entrypoint for the AVEngine backend."""

from app.presentation.api import create_app

app = create_app()
