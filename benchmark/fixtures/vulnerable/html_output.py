from fastapi.responses import HTMLResponse


def render_name(name: str):
    return HTMLResponse(f"<p>{name}</p>")
