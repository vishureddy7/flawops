"""Local read-only security dashboard. No scanning or mutations over HTTP."""
from collections import Counter
from contextlib import closing
from html import escape
from pathlib import Path
import argparse
import sqlite3
import os

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

CSS = '''
:root{color-scheme:dark;--bg:#10151e;--panel:#192230;--line:#314155;--muted:#9aabbd;--accent:#75dbcc}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#e7edf5;font:15px/1.55 system-ui,sans-serif}main{max-width:1250px;margin:auto;padding:32px 22px 60px}h1{font-size:30px;margin:0}h2{font-size:19px;margin:28px 0 12px}p{color:var(--muted)}.eyebrow{color:var(--accent);letter-spacing:.14em;font-size:11px;font-weight:700;text-transform:uppercase}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.panel,.metric{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:17px}.metric b{font-size:30px;display:block}.metric span{color:var(--muted);font-size:12px}.cols{display:grid;grid-template-columns:1fr 1fr;gap:14px}.barrow{display:grid;grid-template-columns:90px 1fr 45px;gap:8px;align-items:center;margin:8px 0}progress{width:100%;accent-color:var(--accent)}.table{overflow:auto;border:1px solid var(--line);border-radius:8px}table{border-collapse:collapse;width:100%;background:var(--panel);font-size:13px}th,td{padding:12px;text-align:left;border-bottom:1px solid var(--line);overflow-wrap:anywhere;max-width:380px}th{color:var(--muted);font-weight:600;white-space:nowrap}tr:last-child td{border-bottom:0}.critical,.high,.failed{color:#ffaaa9}.medium,.imported{color:#f6ce7d}.completed,.verified_fixed{color:var(--accent)}.muted{color:var(--muted)}code{font-size:12px}a{color:var(--accent)}@media(max-width:720px){.cols{grid-template-columns:1fr}main{padding:20px 12px}}
'''


def read_state(path: Path):
    """Use a read-only SQLite connection; never create or migrate the engine DB."""
    if not path.is_file():
        return {k: [] for k in ('runs', 'findings', 'events', 'cvss_assessments')}
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.row_factory = sqlite3.Row
        # Read a consistent snapshot while the CLI may write.
        db.execute('BEGIN')
        tables = ('runs', 'findings', 'events', 'cvss_assessments')
        return {table: [dict(row) for row in db.execute('SELECT * FROM ' + table)] for table in tables}


def summary(state):
    active = [f for f in state['findings'] if f['state'] not in ('false_positive', 'verified_fixed', 'risk_accepted')]
    return {'findings': len(state['findings']), 'active': len(active),
            'high_critical': sum(f['severity'] in ('high', 'critical') for f in active),
            'runs': len(state['runs']), 'failed_runs': sum(r['status'] == 'failed' for r in state['runs']),
            'severity': dict(Counter(f['severity'] for f in active)),
            'lifecycle': dict(Counter(f['state'] for f in state['findings']))}


def text(value):
    return escape(str(value if value is not None else '—'), quote=True)


def table(headers, rows):
    head = ''.join('<th scope="col">' + text(h) + '</th>' for h in headers)
    body = ''.join('<tr>' + ''.join('<td>' + text(v) + '</td>' for v in row) + '</tr>' for row in rows)
    if not body:
        body = '<tr><td colspan="' + str(len(headers)) + '">No records yet.</td></tr>'
    return '<div class="table"><table><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table></div>'


def bars(counts, keys):
    total = max(1, sum(counts.values()))
    return ''.join(f'<div class="barrow"><span>{text(k)}</span><progress aria-label="{text(k)}" value="{counts.get(k,0)}" max="{total}"></progress><span>{counts.get(k,0)}</span></div>' for k in keys)


def render(state):
    s = summary(state)
    metrics = ''.join(f'<div class="metric"><span>{text(k)}</span><b>{v}</b></div>' for k,v in [('All findings',s['findings']),('Active findings',s['active']),('Active high / critical',s['high_critical']),('Scan runs',s['runs']),('Failed scans',s['failed_runs'])])
    latest = {}
    for a in sorted(state['cvss_assessments'], key=lambda r:r['id']):
        latest[a['finding_id']] = a
    findings = table(['Asset','Scanner','Rule','Location','Severity','Lifecycle','Reviewed CVSS','Fingerprint'], [(f['asset'],f['tool'],f['rule'],f['locator'],f['severity'],f['state'],latest.get(f['id'],{}).get('score'),f['id']) for f in state['findings']])
    runs = table(['Time (UTC)','Asset','Tool','Status','Duration (s)','Revision','Run ID'],[(r['created'],r['asset'],r['tool'],r['status'],r['duration'],r['revision'],r['id']) for r in reversed(state['runs'])])
    events = table(['Time (UTC)','Finding','From','To','Reason'],[(e['created'],e['finding_id'],e['old_state'],e['new_state'],e['reason']) for e in reversed(state['events'])])
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FlawOps | Security dashboard</title><style>{CSS}</style></head><body><main><div class="eyebrow">FlawOps / Application security</div><h1>Security overview</h1><p>Local read-only dashboard · Scanner observations are not automatically confirmed vulnerabilities. <a href="/">Refresh</a> · <a href="/ai">AI assessments</a></p><div class="metrics">{metrics}</div><h2>Security posture</h2><div class="cols"><div class="panel"><b>Active severity distribution</b>{bars(s['severity'],['critical','high','medium','low','info','unknown'])}</div><div class="panel"><b>Finding lifecycle</b>{bars(s['lifecycle'],['discovered','confirmed','fix_pending','verified_fixed','false_positive','risk_accepted'])}</div></div><h2>Vulnerability inventory</h2>{findings}<h2>Scan history</h2><p>Failed and imported runs do not establish clean coverage.</p>{runs}<h2>Audit history</h2>{events}<p>Use the CLI to triage or assign reviewed CVSS vectors. No mutations are exposed over HTTP.</p></main></body></html>'''


def selected_state(path=None):
    if path is None and os.getenv('FLAWOPS_ENGINE_BACKEND','sqlite')=='postgres':
        from flawops.postgres import connect, read_report
        try:
            with closing(connect()) as conn:
                return read_report(conn)
        except Exception as exc:
            raise sqlite3.OperationalError('PostgreSQL unavailable') from exc
    return read_state(Path(path or 'artifacts/flawops.db'))


def create_app(path=None):
    app = FastAPI(title='FlawOps dashboard', docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost'])
    @app.middleware('http')
    async def local_security(request: Request, call_next):
        if not request.client or request.client.host not in ('127.0.0.1','::1'):
            return JSONResponse({'detail':'Local access only'},status_code=403)
        response = await call_next(request)
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Cache-Control']='no-store'
        response.headers['Referrer-Policy']='no-referrer'
        return response
    @app.get('/', response_class=HTMLResponse)
    def index():
        try: return HTMLResponse(render(selected_state(path)))
        except sqlite3.Error: return HTMLResponse('Finding database unavailable. Run the engine report command first.',status_code=503)
    @app.get('/ai', response_class=HTMLResponse)
    def ai_index():
        from flawops.ai import read_assessments, AIError
        try:
            rows = read_assessments() if path is None else []
            content = table(['Finding','Model','Verdict','Explanation','Remediation','Verification','Limitations','Created'],
                            [(r['finding_id'],r['model'],r['verdict'],r['explanation'],r['remediation'],r['verification'],r['limitations'],r['created']) for r in rows])
            return HTMLResponse(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>FlawOps AI assessments</title><style>{CSS}</style></head><body><main><h1>AI-assisted triage</h1><p>Advisory only. Human review required. No automatic changes to finding state or gates. <a href="/">Back to overview</a></p>{content}</main></body></html>')
        except (AIError, sqlite3.Error, ValueError, KeyError):
            return HTMLResponse('AI assessment database unavailable',status_code=503)
    @app.get('/api/summary')
    def stats():
        try: return summary(selected_state(path))
        except sqlite3.Error: return JSONResponse({'detail':'Database unavailable'},status_code=503)
    return app


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',type=Path,help='Explicit SQLite database override')
    args=parser.parse_args()
    import uvicorn
    uvicorn.run(create_app(args.db),host='127.0.0.1',port=8200,proxy_headers=False,workers=1)

if __name__=='__main__': main()
