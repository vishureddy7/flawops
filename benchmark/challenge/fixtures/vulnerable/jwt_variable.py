import jwt
def identity(token, key):
    options = {"verify_signature": False}
    return jwt.decode(token, key, algorithms=["HS256"], options=options)["sub"]
