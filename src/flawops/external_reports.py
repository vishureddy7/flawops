"""Metadata-only adapters for offline CodeQL SARIF and Checkov JSON reports."""
from hashlib import sha256
from math import isfinite
import re
from urllib.parse import unquote, urlsplit

from flawops.models import Severity


def codeql(data):
    from flawops.engine import records, path_id, line_id, identifier
    if not isinstance(data,dict) or data.get('version')!='2.1.0': raise ValueError('Expected SARIF 2.1.0')
    runs=records(data['runs'])
    if not runs: raise ValueError('Missing SARIF runs')
    for run in runs:
        driver=run['tool']['driver']
        if driver['name'].lower()!='codeql': raise ValueError('Not a CodeQL report')
        rules={r['id']:r for r in records(driver.get('rules',[]))}
        for result in records(run['results']):
            rule=identifier(result['ruleId'])
            props=rules.get(rule,{}).get('properties',{})
            score=props.get('security-severity')
            sev=Severity.UNKNOWN
            if score is not None:
                score=float(score)
                if not isfinite(score) or not 0<=score<=10: raise ValueError('Invalid security severity')
                sev=Severity.CRITICAL if score>=9 else Severity.HIGH if score>=7 else Severity.MEDIUM if score>=4 else Severity.LOW if score>0 else Severity.INFO
            weakness=None
            for tag in props.get('tags',[]):
                match=re.fullmatch(r'external/cwe/cwe-([0-9]+)',str(tag),re.I)
                if match and int(match[1])>0: weakness='CWE-'+str(int(match[1])); break
            locs=records(result['locations'])
            if not locs: raise ValueError('Missing result location')
            for loc in locs:
                p=loc['physicalLocation']; uri=p['artifactLocation']['uri']; parsed=urlsplit(uri)
                if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment: raise ValueError('Expected relative SARIF path')
                path=path_id(unquote(uri)); region=p['region']
                yield rule,path+':'+line_id(region['startLine'])+':'+line_id(region.get('startColumn',1)),sev,weakness


def checkov(data):
    from flawops.engine import records, identifier, path_id, line_id, severity
    reports=records(data) if isinstance(data,list) else records([data])
    if not reports: raise ValueError('Missing Checkov reports')
    for report in reports:
        results=report['results']; checks=records(results['failed_checks']); count=report['summary']['failed']
        if type(count) is not int or count!=len(checks): raise ValueError('Checkov count mismatch')
        if results.get('parsing_errors'): raise ValueError('Checkov parse errors')
        for check in checks:
            raw_path=check['file_path']
            path=path_id(raw_path.removeprefix('/src/') if raw_path.startswith('/src/') else raw_path.removeprefix('/'))
            line=line_id(check['file_line_range'][0]); rule=identifier(check['check_id'])
            # Stable resource hash disambiguates same-line findings without persisting arbitrary resource text.
            resource=check.get('resource','')
            if not isinstance(resource,str) or len(resource)>4096: raise ValueError('Invalid resource')
            loc=path+':'+line+':'+sha256(resource.encode()).hexdigest()[:16]
            yield rule,loc,severity(check.get('severity')),None


def observations(tool,data):
    if tool=='codeql': return codeql(data)
    if tool=='checkov': return checkov(data)
    raise ValueError('Unsupported report')
