from fastapi.responses import HTMLResponse
def welcome(name):
    return HTMLResponse("<p>" + name + "</p>")
