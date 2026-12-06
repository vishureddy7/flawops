import jwt
def identity(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])["sub"]
