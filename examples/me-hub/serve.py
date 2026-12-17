"""Serve the FlashProve judge demo on loopback. Python 3.9+, standard library."""
import argparse
import hashlib
import json
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.error import URLError, HTTPError
from urllib.parse import urlsplit, parse_qs
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
record = json.loads((ROOT / 'evidence/me-testnet.json').read_text())
requests = json.loads((ROOT / 'evidence/requests.json').read_text())
known = {row['name']: row for row in record['cases']}
def rpc(method, params):
    payload = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
    request = Request(record['endpoint'], payload, {'Content-Type': 'application/json'})
    with urlopen(request, timeout=12) as reply:
        obj = json.load(reply)
    if 'error' in obj:
        raise ValueError(str(obj['error']))
    return obj['result']

def run_case(name):
    data = requests[name]
    if hashlib.sha256(bytes.fromhex(data[2:])).hexdigest() != known[name]['requestSha256']:
        raise ValueError('Calldata checksum mismatch')
    chain = int(rpc('eth_chainId', []), 16)
    if chain != record['chainId']:
        raise ValueError('Unexpected chain ID')
    block = rpc('eth_getBlockByNumber', ['latest', False])
    raw = rpc('eth_call', [{'data': data, 'gas':'0x989680'}, block['number']])
    if raw not in ('0x'+'00'*32, '0x'+'00'*31+'01'):
        raise ValueError('RPC returned an invalid ABI boolean')
    if rpc('eth_getBlockByNumber', [block['number'], False])['hash'] != block['hash']:
        raise ValueError('Block changed during RPC check')
    return dict(valid=raw.endswith('01'), raw=raw, chainId=chain, blockNumber=int(block['number'],16), blockHash=block['hash'])

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,directory=str(ROOT/'site/dist'),**kwargs)
    def send_json(self,code,body):
        payload=json.dumps(body).encode()
        self.send_response(code);self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(payload)))
        self.end_headers();self.wfile.write(payload)
    def do_GET(self):
        path=urlsplit(self.path)
        if path.path == '/api/status':
            self.send_json(200,{'engine':'flashprove-local-bridge'});return
        if path.path != '/api/verify':
            return super().do_GET()
        name=parse_qs(path.query).get('case',[''])[0]
        if name not in known:
            self.send_json(400,{'error':'Choose a published fixture case'});return
        try:
            self.send_json(200,run_case(name))
        except (ValueError, URLError, TimeoutError, OSError, KeyError, TypeError) as exc:
            self.send_json(502,{'error':str(exc)})
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=8784);a=p.parse_args()
    server=ThreadingHTTPServer(('127.0.0.1',a.port),Handler)
    print(f'FlashProve demo: http://127.0.0.1:{server.server_port}',flush=True)
    server.serve_forever()
