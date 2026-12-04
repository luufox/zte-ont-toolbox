#!/usr/bin/env python3
"""Local-only UI for this user's ONT; Python stdlib HTTP server."""
import argparse
import contextlib
from datetime import datetime
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
import webbrowser

import device
import factorymode

ROOT = Path(__file__).resolve().parent
DATA_HOME = Path(os.environ.get('ZTE_TOOL_DATA_DIR', str(
    Path.home() / ('Library/Application Support/ZTE ONT Toolbox' if sys.platform == 'darwin'
                   else '.local/share/zte-ont-toolbox'))))
BACKUPS = DATA_HOME / 'backups'
TOKEN = secrets.token_urlsafe(32)
DEVICE_LOCK = threading.Lock()
STATE = {'credentials': None, 'last_info': None, 'downloads': {}}


def host_arg(data):
    value = str(data.get('host', '')).strip()
    address = ipaddress.ip_address(value)
    if not (address.is_private or address.is_link_local or address.is_loopback):
        raise ValueError('请输入光猫的局域网 IP 地址')
    return value


def credentials(data):
    host = host_arg(data)
    user, pw = str(data.get('username', '')), str(data.get('password', ''))
    if user and pw:
        return host, user, pw
    saved = STATE['credentials']
    if data.get('use_saved') and saved and saved['host'] == host:
        return host, saved['username'], saved['password']
    raise ValueError('请填写 Telnet 账号密码，或使用这台设备已获取的凭据')


def redact(text):
    lines = []
    for line in text.splitlines():
        if re.search(r'(?i)(passw?d|password|pwd|secret|wepkey|pskkey)', line):
            line = re.sub(r'(is set to ).*', r'\1••••••', line)
            line = re.sub(r'(\bval=")[^"]*', r'\1••••••', line)
        lines.append(line)
    return '\n'.join(lines)


def summary(rows):
    s = {}
    for row in rows:
        text = row['text']
        if row['command'] == 'setmac show2':
            fields = dict(re.findall(r'^\s*(\w+)\[ID:\s*\d+\] is set to (.+)$', text, re.M))
            for name in ('VENDORID', 'GPONSN', 'SN', 'MAC1', 'SOFTVER'):
                if name in fields:
                    s[name] = fields[name].strip()
            if s.get('VENDORID') and s.get('GPONSN'):
                s['pon_serial'] = s['VENDORID'] + s['GPONSN']
        elif row['command'] == 'uname -a':
            s['kernel'] = text.strip()
        elif row['command'] == 'cat /proc/uptime':
            try:
                seconds = int(float(text.split()[0])); hours, seconds = divmod(seconds, 3600)
                s['uptime'] = f'{hours} 小时 {seconds // 60} 分钟'
            except (ValueError, IndexError):
                pass
        elif row['command'] == 'cat /proc/consoles':
            s['console'] = text.strip()
    return s


def save_file(name, content):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    ident = secrets.token_hex(8)
    filename = datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + ident[:4] + '-' + name
    path = BACKUPS / filename
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(content)
    STATE['downloads'][ident] = path
    return {'id': ident, 'name': filename, 'path': str(path), 'bytes': len(content),
            'sha256': hashlib.sha256(content).hexdigest()}


def check_connection(host):
    statuses = []
    for port in (80, 8080, 23):
        try:
            with socket.create_connection((host, port), timeout=1.5):
                statuses.append({'port': port, 'open': True})
        except OSError:
            statuses.append({'port': port, 'open': False})
    result = {'host': host, 'ports': statuses}
    try:
        arp = subprocess.run(['/usr/sbin/arp', '-n', host], capture_output=True, text=True, timeout=2)
        match = re.search(r' at ([\da-f:]+) on (\w+)', arp.stdout)
        if match:
            result['mac'], result['interface'] = match.groups()
    except (OSError, subprocess.TimeoutExpired):
        pass
    for entry in statuses:
        if entry['open'] and entry['port'] in (80, 8080):
            conn = http.client.HTTPConnection(host, entry['port'], timeout=3)
            try:
                conn.request('GET', '/')
                response = conn.getresponse(); response.read(65536)
                result['http_status'] = response.status; result['web_port'] = entry['port']
                break
            except OSError:
                pass
            finally:
                conn.close()
    return result


def action(name, data):
    if name == 'check':
        return check_connection(host_arg(data))
    if name == 'info':
        host, user, pw = credentials(data)
        groups = ['system', 'identity'] if data.get('group') == 'overview' else [data.get('group', 'system')]
        rows = []
        for group in groups:
            rows.extend(device.collect(host, user, pw, group))
        STATE['credentials'] = {'host': host, 'username': user, 'password': pw}
        result = {'host': host, 'summary': summary(rows), 'rows': rows,
                  'time': datetime.now().astimezone().isoformat()}
        if not data.get('show_sensitive'):
            result['rows'] = [{**r, 'text': redact(r['text'])} for r in rows]
        STATE['last_info'] = result
        return result
    if name == 'backup':
        host, user, pw = credentials(data)
        path = str(data.get('path', ''))
        content = device.backup_config(host, user, pw, path)
        return save_file(Path(path).name, content)
    if name == 'report':
        if not STATE['last_info']:
            raise ValueError('请先读取设备信息')
        content = json.dumps(STATE['last_info'], ensure_ascii=False, indent=2).encode()
        return save_file('device-info.json', content)
    if name == 'credentials':
        host, user, pw = credentials(data)
        return {'host': host, 'username': user, 'password': pw}
    if name == 'factory':
        host = host_arg(data)
        if data.get('service') not in ('telnet', 'serial'):
            raise ValueError('不支持的服务')
        args = factorymode.parser().parse_args(['open', '-i', host, '-p', str(int(data.get('port', 80)))])
        args.serial = data['service'] == 'serial'
        args.profile = str(data.get('profile', 'upstream'))
        if args.profile not in ('upstream', 'exe'):
            raise ValueError('未知协议模式')
        diagnostics = io.StringIO()
        with contextlib.redirect_stdout(diagnostics):
            result = factorymode.execute(args)
        result['diagnostics'] = diagnostics.getvalue()
        if result.get('success') and result.get('telnet_password'):
            STATE['credentials'] = {'host': host, 'username': result['telnet_username'], 'password': result.pop('telnet_password')}
            result['credential_loaded'] = True
        return result
    raise ValueError('未知操作')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Never log request bodies, credentials, or device output.
        pass

    def valid_host(self):
        port = self.server.server_port
        return self.headers.get('Host') in (f'127.0.0.1:{port}', f'localhost:{port}')

    def send(self, status, body, content_type='application/json; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers(); self.wfile.write(body)

    def json(self, value, status=200):
        self.send(status, json.dumps(value, ensure_ascii=False).encode())

    def do_GET(self):
        if not self.valid_host():
            return self.json({'error': 'Invalid Host'}, 403)
        if self.path == '/':
            html = (ROOT / 'ui.html').read_text().replace('__API_TOKEN__', TOKEN)
            return self.send(200, html.encode(), 'text/html; charset=utf-8')
        if self.headers.get('X-ZTE-Token') != TOKEN:
            return self.json({'error': 'Unauthorized'}, 403)
        if self.path == '/api/state':
            c = STATE['credentials']
            return self.json({'saved_host': c['host'] if c else None,
                              'saved_username': c['username'] if c else None,
                              'groups': list(device.READ_GROUPS)})
        if self.path.startswith('/download/'):
            path = STATE['downloads'].get(self.path.split('/')[-1])
            if path:
                return self.send(200, path.read_bytes(), 'application/octet-stream')
        self.json({'error': 'Not found'}, 404)

    def do_POST(self):
        expected_origin = f'http://{self.headers.get("Host", "")}'
        if not self.valid_host() or self.headers.get('X-ZTE-Token') != TOKEN or self.headers.get('Origin') not in (None, expected_origin):
            return self.json({'error': 'Unauthorized'}, 403)
        if self.headers.get('Content-Type') != 'application/json':
            return self.json({'error': 'JSON required'}, 415)
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384:
                raise ValueError('请求大小不合法')
            data = json.loads(self.rfile.read(size))
            if not self.path.startswith('/api/'):
                raise ValueError('未知路径')
            if not DEVICE_LOCK.acquire(blocking=False):
                return self.json({'error': '上一项操作仍在进行，请稍候'}, 409)
            try:
                result = action(self.path.removeprefix('/api/'), data)
            finally:
                DEVICE_LOCK.release()
            self.json(result)
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError) as exc:
            self.json({'error': str(exc)}, 400)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, default=8765)
    p.add_argument('--no-browser', action='store_true')
    args = p.parse_args()
    try:
        server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    except OSError as exc:
        if exc.errno != 48:
            raise
        connection = http.client.HTTPConnection('127.0.0.1', args.port, timeout=2)
        try:
            connection.request('GET', '/')
            page = connection.getresponse().read(65536).decode(errors='replace')
            if '<title>光猫工具 · 本机工作台</title>' not in page:
                raise RuntimeError(f'端口 {args.port} 已被其他程序使用')
        finally:
            connection.close()
        url = f'http://127.0.0.1:{args.port}'
        print(f'光猫工具已经运行：{url}', flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        return
    url = f'http://127.0.0.1:{server.server_port}'
    print(f'光猫工具已启动：{url}\n仅在本机开放。按 Ctrl+C 退出。', flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
