from fastapi import Response


def set_session(response: Response, token: str):
    response.set_cookie("session", token, secure=True, httponly=True, samesite="lax")
