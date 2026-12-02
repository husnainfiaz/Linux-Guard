import json
from pathlib import Path
from auditor import Auditor,report
from ui import page,metrics,table,bars,e,serve
ROOT=Path(__file__).resolve().parent

def demo():return report(json.loads((ROOT/'sample-data'/'demo.json').read_text()),'Synthetic demonstration (not your host)')
def action(path,kind,body):
    if path=='/demo':return demo()
    if path=='/audit':return Auditor().run()
    raise ValueError('Unknown action.')
def render(r,token,error=None):
    b=(f'<div class="panel error">{e(error)}</div>' if error else '')+f'<section class="panel no-print"><h2>System assessment</h2><p class="muted">Read-only checks · no sudo needed · never changes settings</p><div class="actions"><form method="post" action="/audit?token={token}"><button>Audit this Linux host</button></form><form method="post" action="/demo?token={token}"><button class="secondary">Load demo</button></form><a class="button secondary" href="/report.json">Export JSON</a></div></section><p class="muted">{e(r["source"])} · {e(r["timestamp_utc"])}</p>'
    b+=metrics([('Checks',len(r['checks'])),('Pass',r['counts']['pass']),('Warnings',r['counts']['warn']),('Failures',r['counts']['fail']),('Unknown',r['counts']['unknown']),('Assessed pass rate',str(r['pass_rate'])+'%' if r['pass_rate'] is not None else 'N/A')])
    b+='<section class="panel"><h2>Check distribution</h2>'+bars(r['counts'])+'</section><section class="panel"><h2>Detailed findings & remediation guidance</h2><div class="scroll"><table><thead><tr>'+''.join(f'<th>{x}</th>' for x in ['ID / Category','Check','Status','Evidence','Recommendation'])+'</tr></thead><tbody>'
    for c in sorted(r['checks'],key=lambda c:({'fail':0,'warn':1,'unknown':2,'pass':3}[c['status']],c['id'])):
        b+=f'<tr><td>{e(c["id"])}<br><small>{e(c["category"])}</small></td><td>{e(c["title"])}</td><td><span class="state {e(c["status"])}">{e(c["status"])}</span></td><td>{e(c["evidence"])}</td><td>{e(c["recommendation"])}</td></tr>'
    b+='</tbody></table></div></section><section class="panel"><h2>Assessment scope</h2>'+''.join(f'<p class="muted">{e(n)}</p>' for n in r['notes'])+'</section>'
    return page('LinuxGuard','Read-only Linux hardening assessment',b)
if __name__=='__main__':serve('LinuxGuard',5002,render,demo,action)
