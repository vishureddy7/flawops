"""Non-mutating pre-publication checks; run only on your owned repository."""
from pathlib import Path, PurePosixPath
import os
import subprocess
import tempfile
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
    # Scan a bare mirror rather than the working tree. Untracked secrets and
    # private local artifacts are never mounted into the scanner.
    if git('rev-parse', '--is-shallow-repository').strip() != b'false':
        print('Publication blocked: shallow history.'); return 2
    with tempfile.TemporaryDirectory(prefix='flawops-history-') as temp:
        mirror = Path(temp) / 'repo.git'
        subprocess.run(['git', 'clone', '--quiet', '--mirror', '--no-local',
                        str(root), str(mirror)], check=True, timeout=120)
        ref_args = ['for-each-ref', '--format=%(refname) %(objectname)']
        if git(*ref_args) != git('-C', str(mirror), *ref_args):
            print('Publication blocked: mirror refs differ from source.'); return 2
        if git('rev-parse', 'HEAD') != git('-C', str(mirror), 'rev-parse', 'HEAD'):
            print('Publication blocked: mirror HEAD differs from source.'); return 2
        # Remove the local source path from scanner remote metadata without
        # touching any refs or configuring a real network destination.
        git('-C', str(mirror), 'config', 'remote.origin.url',
            'https://example.invalid/flawops.git')
        result = subprocess.run(['docker','run','--rm','--pull','never','--network','none',
            '--user', f'{os.getuid()}:{os.getgid()}',
            '--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
            '--memory','1g','--cpus','2','-e','HOME=/tmp',
            '-e','GIT_CONFIG_NOSYSTEM=1','-e','GIT_CONFIG_GLOBAL=/dev/null',
            '-e','GIT_CONFIG_COUNT=1','-e','GIT_CONFIG_KEY_0=safe.directory',
            '-e','GIT_CONFIG_VALUE_0=/repo','-v',f'{mirror}:/repo:ro', '-w','/repo',IMAGE,
            'git','/repo','--log-opts=--all --full-history --no-ext-diff --no-textconv -m',
            '--redact=100','--exit-code','23','--no-banner','--log-level','warn'],
            timeout=300, capture_output=True)
        # Some Gitleaks Git failures are logged but return exit status zero.
        # At warn level even a warning blocks publication. Never echo raw logs.
        if result.returncode or result.stderr.strip() or result.stdout.strip():
            print(f'Publication blocked: scanner exit={result.returncode}, '
                  f'diagnostics={bool(result.stderr.strip() or result.stdout.strip())}. '
                  'Review locally; do not push.'); return 2
        if git('status', '--porcelain') or git(*ref_args) != git('-C', str(mirror), *ref_args):
            print('Publication blocked: repository changed during scan.'); return 2
    print('Pre-publication checks passed. Manual evidence and credential review still required.'); return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, subprocess.SubprocessError):
        print('Publication blocked: Git or scanner execution failed.', file=sys.stderr)
        raise SystemExit(2)
