"""Loopback integration tests. No ONT needed or contacted."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'upstream'))
from zte_factroymode import WebFac, pad


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        status, response = 200, b''
        if self.path == '/webFac':
            plain = body.decode()
            if plain == 'SendSq.gch':
                status = 400
            elif plain.startswith('SendSq.gch?rand='):
                rand = int(plain.split('=')[1].strip())
                if self.server.version == 2:
                    response = b'newrand=37'
                    index = (((0x1000193 * rand) & 0x3f) ^ 37) % 60
                    pool = WebFac.AES_KEY_POOL_NEW
                else:
                    index, pool = rand, WebFac.AES_KEY_POOL
                self.server.cipher = AES.new(bytes(b ^ 0xa5 for b in pool[index:index+24]), AES.MODE_ECB)
        elif self.path == '/webFacEntry':
            plain = self.server.cipher.decrypt(body).rstrip(b'\0').decode()
            if plain.startswith('CheckLoginAuth.gch'):
                if self.server.reject:
                    status = 401
                else:
                    response = self.server.cipher.encrypt(pad(b'FactoryMode.gch', 16))
                    response += b'\x23\x01'  # Observed non-AES trailer on the F657GV9.
            elif plain.startswith('FactoryMode.gch'):
                response = self.server.cipher.encrypt(pad(b'FactoryModeAuth.gch?user=testuser&pass=testpassword', 16))
            elif plain != 'SendInfo.gch?info=6|':
                status = 400
        else:
            plain, status = '', 404
        self.server.events.append(plain)
        self.send_response(status)
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)


results = []
for profile, version, reject in [('upstream', 1, False), ('upstream', 2, False),
                                  ('exe', 1, False), ('upstream', 1, True)]:
    with ThreadingHTTPServer(('127.0.0.1', 0), Mock) as server:
        server.version, server.reject, server.events = version, reject, []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run = subprocess.run([sys.executable, str(ROOT / 'factorymode.py'),
                                  'open', '-i', '127.0.0.1', '-p', str(server.server_port),
                                  '--profile', profile], capture_output=True, text=True, timeout=10)
            data = json.loads(run.stdout)
            assert data['success'] is (not reject), (run.stdout, run.stderr)
            assert run.returncode == (1 if reject else 0)
            actions = [e for e in server.events if e.startswith('FactoryMode.gch')]
            assert len(actions) == (0 if reject else 1), server.events
            if not reject:
                assert data['telnet_password'] == 'testpassword'
                auth = next(e for e in server.events if e.startswith('CheckLoginAuth.gch'))
                assert ('?version50&' in auth) if profile == 'upstream' else ('?time' in auth)
            results.append({'profile': profile, 'protocol': version, 'rejected_auth': reject, 'passed': True})
        finally:
            server.shutdown()
(ROOT / 'protocol-tests.json').write_text(json.dumps(results, indent=2) + '\n')
print(json.dumps(results, indent=2))
