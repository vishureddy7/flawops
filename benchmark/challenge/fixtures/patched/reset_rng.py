import secrets
def issue_reset():
    return secrets.token_hex(16)
