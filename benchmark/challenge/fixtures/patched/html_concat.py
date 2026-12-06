from fastapi.responses import HTMLResponse
from html import escape
def welcome(name):
    return HTMLResponse(f"<p>{escape(name)}</p>")
