def set_session(response, token):
    response.set_cookie("session", token, secure=False, httponly=True)
