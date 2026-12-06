from argon2 import PasswordHasher

def hash_password(password):
    return PasswordHasher().hash(password)
