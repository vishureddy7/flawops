"""Non-mutating pre-publication checks; run only on your owned repository."""
from pathlib import Path, PurePosixPath
import subprocess
import sys

IMAGE = 'ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f'


def private_path(path: str) -> bool:
    p = PurePosixPath(path)
    return (any(part in {'.venv', 'artifacts', '__pycache__', '.pytest_cache'} for part in p.parts)
            or 'reports/private' in path
            or any(part == '.env' or (part.startswith('.env.') and part != '.env.example') for part in p.parts)
            or p.suffix.lower() in {'.db', '.sqlite', '.sqlite3', '.pem', '.key', '.p12', '.pfx', '.har'})


def git(*args: str) -> bytes:
    return subprocess.check_output(['git', *args], timeout=120)


def main() -> int:
    root = Path(git('rev-parse', '--show-toplevel').decode().strip())
    if root != Path.cwd().resolve():
        print('Run from the repository root.'); return 2
    if git('status', '--porcelain'):
        print('Commit reviewed release files first; working tree must be clean.'); return 2
    names = git('ls-files', '-z') + b'\0' + git('log', '--all', '--format=', '--name-only', '-z')
    blocked = sorted({n for n in names.decode(errors='replace').split('\0') if n and private_path(n.strip('\n'))})
    if blocked:
        print(f'Publication blocked: {len(blocked)} potentially private tracked/historical paths. Review git history privately.'); return 2
    print('Tracked and historical path checks passed. Running redacted Git history scan.', flush=True)
    code = subprocess.run(['docker','run','--rm','--pull','never','--network','none',
        '--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
        '--memory','1g','--cpus','2','-e','GIT_CONFIG_COUNT=1','-e','GIT_CONFIG_KEY_0=safe.directory',
        '-e','GIT_CONFIG_VALUE_0=/repo','-v',f'{root}:/repo:ro', '-w','/repo',IMAGE,
        'git','/repo','--log-opts=--all --full-history','--redact=100','--exit-code','23','--no-banner'], timeout=300).returncode
    if code != 0:
        print(f'Publication blocked: history scan returned {code}. Review locally; do not push.'); return 2
    print('Pre-publication checks passed. Manual evidence and credential review still required.'); return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, subprocess.SubprocessError):
        print('Publication blocked: Git or scanner execution failed.', file=sys.stderr)
        raise SystemExit(2)
