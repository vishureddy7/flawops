"""Create local-only secrets without replacing existing credentials."""
import os
import secrets
from pathlib import Path
from dotenv import dotenv_values

ACCOUNTS = {'alice': 'LAB_ALICE_PASSWORD', 'bob': 'LAB_BOB_PASSWORD',
            'charlie': 'LAB_CHARLIE_PASSWORD'}


def configure(path: Path) -> None:
    if not path.is_file() or path.is_symlink():
        raise RuntimeError('Expected regular .env from Phase 2.2')
    os.chmod(path, 0o600)
    existing = dotenv_values(path)
    if not existing.get('LAB_DB_PASSWORD'):
        raise RuntimeError('LAB_DB_PASSWORD missing')
    additions = {'LAB_JWT_SECRET': secrets.token_hex(32),
                 **{key: secrets.token_urlsafe(24) for key in ACCOUNTS.values()}}
    with path.open('a') as handle:
        for key, value in additions.items():
            if not existing.get(key):
                handle.write(f'\n{key}={value}\n')


if __name__ == '__main__':
    configure(Path(__file__).resolve().parents[1] / '.env')
    print('Local authentication configuration ready (.env; do not share).')
