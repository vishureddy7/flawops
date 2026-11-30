"""Restore synthetic lab data, hashing passwords supplied by local configuration."""
import os
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy.orm import Session
from lab.auth import HASHER, verify_password
from lab.configure_auth import ACCOUNTS
from lab.db import get_engine
from lab.models import ProjectRow, TenantRow, UserRow


def configured_passwords() -> dict[str, str]:
    load_dotenv(Path(__file__).resolve().parents[1] / '.env', override=False)
    passwords = {name: os.getenv(key, '') for name, key in ACCOUNTS.items()}
    if any(len(value) < 16 for value in passwords.values()):
        raise RuntimeError('Run python -m lab.configure_auth first')
    return passwords


def seed(session: Session, passwords: dict[str, str]) -> None:
    session.merge(TenantRow(id='company-a', name='Company A'))
    session.merge(TenantRow(id='company-b', name='Company B'))
    session.flush()
    for uid, name, tenant, role in [(1,'Alice','company-a','admin'),
                                   (2,'Bob','company-b','admin'),
                                   (3,'Charlie','company-a','employee')]:
        username = name.lower()
        row = session.get(UserRow, uid)
        encoded = row.password_hash if row else None
        password = passwords[username]
        if not encoded or not verify_password(password, encoded) or HASHER.check_needs_rehash(encoded):
            encoded = HASHER.hash(password)
        session.merge(UserRow(id=uid, name=name, tenant_id=tenant, username=username,
                              password_hash=encoded, role=role))
    session.merge(ProjectRow(id=101, name='Website Redesign', tenant_id='company-a'))
    session.merge(ProjectRow(id=201, name='Customer Portal', tenant_id='company-b'))
    session.commit()


if __name__ == '__main__':
    with Session(get_engine()) as session:
        seed(session, configured_passwords())
    print('Synthetic lab data and password hashes seeded')
