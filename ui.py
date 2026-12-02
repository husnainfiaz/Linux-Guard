from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
import json, secrets, argparse, sys

CSS = '''
:root{color-scheme:dark;--bg:#0b1220;--panel:#121e30;--line:#25354b;--text:#e6edf7;--muted:#9aacbf;--accent:#58d9cb}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}main{max-width:1180px;margin:auto;padding:36px 24px 60px}header{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:28px}h1{font-size:34px;line-height:1.1;margin:0}h2{font-size:19px;margin:0 0 14px}h3{font-size:15px}p{margin:8px 0}small,.muted{color:var(--muted)}.eyebrow{font:700 11px/1.4 system-ui;letter-spacing:2px;color:var(--accent);text-transform:uppercase}.tag{border:1px solid var(--line);padding:6px 10px;border-radius:6px;color:var(--accent);white-space:nowrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin:20px 0}.panel,.metric{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:14px}.metric{margin:0}.metric strong{display:block;font-size:30px;letter-spacing:-1px}.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}button,.button{background:var(--accent);color:#062b2e;border:0;border-radius:6px;padding:10px 14px;font-weight:700;text-decoration:none;cursor:pointer}.secondary{background:transparent;color:var(--text);border:1px solid var(--line)}input{max-width:100%;color:var(--muted)}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px;text-align:left}th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.7px}th,td{padding:10px 9px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}td:first-child{font-weight:600}.barline{display:grid;grid-template-columns:110px 1fr 55px;align-items:center;gap:10px;margin:12px 0}.track{background:#25354b;border-radius:4px;height:10px;overflow:hidden}.fill{background:var(--accent);height:100%;border-radius:4px}.state{font-weight:700;text-transform:uppercase;font-size:11px;letter-spacing:.5px}.pass,.low{color:#74e4a6}.warn,.medium{color:#ffd078}.fail,.high{color:#ff9b9b}.unknown,.info{color:#aabbd3}footer{margin-top:24px;color:var(--muted);font-size:12px}.error{border-color:#a94b57;color:#ffc0c0}code{color:var(--accent)}@media(max-width:600px){header{align-items:start;flex-direction:column}main{padding:20px 12px}}@media print{:root{color-scheme:light;--bg:white;--panel:white;--line:#ccc;--text:#111;--muted:#555;--accent:#12605e} .actions,.no-print{display:none}main{max-width:none;padding:0}.panel{break-inside:avoid}.state{color:#222}}
'''
def e(x): return escape(str(x), quote=True)
def page(name, subtitle, body):
    return f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(name)}</title><style>{CSS}</style></head><body><main><header><div><div class="eyebrow">Security engineering / Portfolio project</div><h1>{e(name)}</h1><p class="muted">{e(subtitle)}</p></div><span class="tag">LOCAL / v1.0</span></header>{body}<footer>Local-only security analysis • Authorized systems and data only • No external telemetry</footer></main></body></html>'
def metrics(items):
    return '<div class="grid">'+''.join(f'<div class="metric"><small>{e(k)}</small><strong>{e(v)}</strong></div>' for k,v in items)+'</div>'
def table(headers, rows):
    return '<div class="scroll"><table><thead><tr>'+''.join(f'<th>{e(h)}</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join(f'<td>{e(c)}</td>' for c in r)+'</tr>' for r in rows)+'</tbody></table></div>'
def bars(counts):
    maxv=max(counts.values(),default=1) or 1
    return ''.join(f'<div class="barline"><span>{e(k)}</span><div class="track"><div class="fill" style="width:{100*v/maxv:.1f}%"></div></div><span>{v}</span></div>' for k,v in counts.items()) or '<p class="muted">No data.</p>'

def serve(name, port, render, initial, action, max_body=1024):
    parser=argparse.ArgumentParser(description=name+' local dashboard');parser.add_argument('--port',type=int,default=port);args=parser.parse_args()
    # State is process-local; one request is handled at a time to avoid concurrent state changes.
    from http.server import HTTPServer
    token=secrets.token_urlsafe(24)
    state=initial()
    class Handler(BaseHTTPRequestHandler):
        def send_data(self, status, body, kind='text/html; charset=utf-8', filename=None):
            if isinstance(body,str):body=body.encode('utf-8')
            self.send_response(status);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            if filename:self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
            self.end_headers();self.wfile.write(body)
        def allowed(self):
            return self.headers.get('Host') in (f'127.0.0.1:{args.port}',f'localhost:{args.port}')
        def do_GET(self):
            if not self.allowed():return self.send_data(403,'Invalid host','text/plain')
            path=urlsplit(self.path).path
            if path=='/':return self.send_data(200,render(state,token))
            if path=='/report.json':return self.send_data(200,json.dumps(state,indent=2),'application/json',name.lower()+'-report.json')
            self.send_data(404,'Not found','text/plain')
        def do_POST(self):
            nonlocal state
            if not self.allowed():return self.send_data(403,'Invalid host','text/plain')
            origin=self.headers.get('Origin')
            if origin and origin not in (f'http://127.0.0.1:{args.port}',f'http://localhost:{args.port}'):
                return self.send_data(403,'Invalid origin','text/plain')
            parsed=urlsplit(self.path)
            if parse_qs(parsed.query).get('token')!=[token]:return self.send_data(403,'Invalid request token','text/plain')
            try: n=int(self.headers.get('Content-Length','-1'))
            except ValueError: n=-1
            if n<0 or n>max_body:return self.send_data(413,'Request too large or invalid','text/plain')
            self.connection.settimeout(15)
            try:
                new=action(parsed.path,self.headers.get('Content-Type',''),self.rfile.read(n));state=new
                self.send_response(303);self.send_header('Location','/');self.end_headers()
            except (ValueError,OSError) as exc:self.send_data(400,render(state,token,str(exc)))
        def log_message(self,fmt,*args):
            # Avoid logging CSRF tokens and request data.
            print(f'[{name}] {self.command} request',file=sys.stderr)
    with HTTPServer(('127.0.0.1',args.port),Handler) as server:
        print(f'{name}: http://127.0.0.1:{args.port}  (Ctrl+C to stop)',flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
