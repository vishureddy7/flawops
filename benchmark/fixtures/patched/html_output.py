from html import escape
from fastapi.responses import HTMLResponse


def render_name(name: str):
    return HTMLResponse(f"<p>{escape(name)}</p>")
