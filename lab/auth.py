"""Local lab password hashing and signed access tokens."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from dotenv import load_dotenv

HASHER = PasswordHasher()
ISSUER = 'sentinel-lab'
AUDIENCE = 'sentinel-lab-api'
LIFETIME = 900


def signing_key() -> bytes:
    load_dotenv(Path(__file__).resolve().parents[1] / '.env', override=False)
    try:
        key = bytes.fromhex(os.environ.get('LAB_JWT_SECRET', ''))
    except ValueError:
        key = b''
    if len(key) != 32:
        raise RuntimeError('LAB_JWT_SECRET must be 32 random bytes encoded as hex')
    return key


def verify_password(password: str, encoded: str) -> bool:
    try:
        return HASHER.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def issue_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({'sub': str(user_id), 'iss': ISSUER, 'aud': AUDIENCE,
                       'iat': now, 'exp': now + timedelta(seconds=LIFETIME)},
                      signing_key(), algorithm='HS256')


def token_user_id(token: str) -> int:
    claims = jwt.decode(token, signing_key(), algorithms=['HS256'],
                        issuer=ISSUER, audience=AUDIENCE,
                        options={'require': ['sub', 'iss', 'aud', 'iat', 'exp']})
    subject = claims['sub']
    if not isinstance(subject, str) or not subject.isascii() or not subject.isdecimal() or len(subject) > 10:
        raise jwt.InvalidTokenError('Invalid subject')
    user_id = int(subject)
    if not 1 <= user_id <= 2147483647:
        raise jwt.InvalidTokenError('Invalid subject')
    return user_id
