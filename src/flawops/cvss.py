"""Strict CVSS v3.1 base scoring (FIRST specification). No inferred metrics."""
from decimal import Decimal as D, ROUND_HALF_UP

WEIGHTS = {
    'AV': {'N': '.85', 'A': '.62', 'L': '.55', 'P': '.2'},
    'AC': {'L': '.77', 'H': '.44'},
    'UI': {'N': '.85', 'R': '.62'},
    **{k: {'H': '.56', 'L': '.22', 'N': '0'} for k in 'CIA'},
}
ORDER = ('AV','AC','PR','UI','S','C','I','A')


def base_score(vector: str) -> dict:
    parts = vector.split('/')
    if parts[0] != 'CVSS:3.1' or len(parts) != 9:
        raise ValueError('Expected all eight CVSS 3.1 base metrics only')
    m = {}
    for part in parts[1:]:
        key, sep, value = part.partition(':')
        if not sep or key in m or key not in ORDER:
            raise ValueError('Invalid or repeated metric')
        m[key] = value
    if set(m) != set(ORDER) or m['S'] not in ('U','C'):
        raise ValueError('Invalid scope or missing metrics')
    pr = {'N': '.85', 'L': '.62', 'H': '.27'} if m['S']=='U' else {'N': '.85', 'L': '.68', 'H': '.50'}
    try:
        w = {k: D(v[m[k]]) for k,v in WEIGHTS.items()}
        w['PR'] = D(pr[m['PR']])
    except KeyError as exc:
        raise ValueError('Invalid metric value') from exc
    iss = 1-(1-w['C'])*(1-w['I'])*(1-w['A'])
    impact = D('6.42')*iss if m['S']=='U' else D('7.52')*(iss-D('.029'))-D('3.25')*(iss-D('.02'))**15
    exploit = D('8.22')*w['AV']*w['AC']*w['PR']*w['UI']
    raw = D(0) if impact <= 0 else min(D(10), (impact+exploit)*(D('1.08') if m['S']=='C' else 1))
    # FIRST Appendix A: round to five decimal places before rounding upward.
    scaled = int((raw*100000).to_integral_value(rounding=ROUND_HALF_UP))
    score = ((scaled+9999)//10000)/10
    level = 'none' if score==0 else 'low' if score<4 else 'medium' if score<7 else 'high' if score<9 else 'critical'
    return {'version':'3.1','vector':'CVSS:3.1/'+'/'.join(f'{k}:{m[k]}' for k in ORDER),'score':score,'severity':level}
