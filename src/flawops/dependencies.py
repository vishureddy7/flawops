"""Resolve installed lab dependency versions without installing or executing packages."""
from importlib import metadata
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


def installed_requirements(text, lookup=metadata.distribution):
    """Resolve the installed dependency closure for this Python/platform and extras.

    Reject direct URLs, missing packages and inconsistent versions. Only names and
    versions are emitted; package locations and installer metadata are not sent.
    """
    pins = {}
    expanded = {}
    def visit(req, active_extras=('',)):
        if req.marker and not any(req.marker.evaluate({'extra': x}) for x in active_extras):
            return
        if req.url:
            raise ValueError('Direct URL dependencies are not supported')
        name = canonicalize_name(req.name)
        try:
            dist = lookup(name)
        except metadata.PackageNotFoundError as exc:
            raise ValueError('Required lab dependency is not installed') from exc
        version = str(Version(dist.version))
        if not req.specifier.contains(version, prereleases=True):
            raise ValueError('Installed dependency does not satisfy lab requirements')
        if dist.read_text('direct_url.json') is not None:
            raise ValueError('Direct URL installation cannot be identified reliably')
        if name in pins and pins[name] != version:
            raise ValueError('Conflicting installed dependency versions')
        pins[name] = version
        extras = {''} | {canonicalize_name(x) for x in req.extras}
        previous = expanded.setdefault(name, set())
        new = extras - previous
        if not new:
            return
        previous.update(new)
        for dep in dist.requires or ():
            visit(Requirement(dep), tuple(sorted(new)))
    for line in text.splitlines():
        line = line.split(' #', 1)[0].strip()
        if line and not line.startswith('#'):
            visit(Requirement(line))
    if not pins:
        raise ValueError('No installed lab dependencies resolved')
    return ''.join(f'{name}=={version}\n' for name, version in sorted(pins.items()))


def verify_package_coverage(report, pinned):
    """A missing inventory must not masquerade as a clean dependency scan."""
    expected = {tuple(line.split('==', 1)) for line in pinned.splitlines()}
    observed = set()
    if not isinstance(report, dict) or report.get('SchemaVersion') != 2:
        raise ValueError('Invalid Trivy report')
    results = report.get('Results')
    if not isinstance(results, list):
        raise ValueError('Trivy omitted package inventory')
    for result in results:
        if not isinstance(result, dict):
            raise ValueError('Invalid Trivy result')
        if result.get('Target') not in ('requirements.txt', './requirements.txt', '/src/requirements.txt'):
            continue
        for pkg in result.get('Packages') or []:
            observed.add((canonicalize_name(pkg['Name']), str(Version(pkg['Version']))))
    if not expected or not expected.issubset(observed):
        raise ValueError('Trivy did not report all resolved lab packages')
    return len(expected)
