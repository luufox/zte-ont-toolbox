#!/usr/bin/env python3
"""Native CLI adapter for douniwan5788/zte_modem_tools (AGPL-3.0).

Upstream source is preserved in upstream/. Adds one credential pair per run,
timeouts, direct connections, explicit failures, and the captured EXE profile.
"""
import argparse
import contextlib
import getpass
import io
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from urllib.parse import parse_qs

import requests

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'upstream'))
from zte_factroymode import WebFacTelnet, WebFacSerial, pad


class DirectSession(requests.Session):
    def __init__(self, timeout, trace):
        super().__init__()
        self.trust_env = False
        self.timeout = timeout
        self.trace = trace

    def request(self, method, url, **kwargs):
        kwargs.setdefault('timeout', self.timeout)
        # Do not forward factory credentials to a redirected destination.
        kwargs.setdefault('allow_redirects', False)
        response = super().request(method, url, **kwargs)
        self.trace.append({'method': method.upper(), 'path': response.request.path_url,
                           'status': response.status_code, 'response_bytes': len(response.content)})
        return response


def encrypted_exchange(tool, command):
    response = tool.S.post(f'http://{tool.ip}:{tool.port}/webFacEntry',
                           data=tool.chiper.encrypt(pad(command.encode(), 16)))
    if response.status_code != 200:
        raise RuntimeError(f'Factory request rejected: HTTP {response.status_code}')
    # This F657GV9 firmware appends stray bytes after the complete AES blocks.
    # The EXE consumes a NUL-terminated string. Decode complete blocks only and
    # require the terminator; never fabricate missing encrypted bytes.
    count = len(response.content) // 16 * 16
    if not count:
        raise RuntimeError('Empty or truncated encrypted response')
    plain = tool.chiper.decrypt(response.content[:count])
    if b'\0' not in plain:
        raise RuntimeError('Incomplete factory response: no string terminator')
    return plain.split(b'\0', 1)[0]


def parser():
    p = argparse.ArgumentParser(description='Mac native ZTE FactoryMode (one credential pair per run)')
    p.add_argument('action', choices=['open', 'close'])
    p.add_argument('-i', '--ip', required=True)
    p.add_argument('-p', '--port', type=int, default=80, help='HTTP port; default 80')
    p.add_argument('-u', '--user', default='factorymode')
    p.add_argument('-pw', '--password', help='Factory authentication password; prefer environment or prompt')
    p.add_argument('--ask-password', action='store_true')
    p.add_argument('-l', '--license', help='Accepted for EXE command compatibility; not used by Python')
    p.add_argument('-serial', '--serial', action='store_true', help='Control serial access instead of Telnet')
    p.add_argument('--profile', choices=['upstream', 'exe'], default='upstream')
    p.add_argument('--timeout', type=float, default=5)
    p.add_argument('-o', '--output', type=Path, help='Save result, including returned credentials, with mode 0600')
    return p


def execute(args):
    if not 1 <= args.port <= 65535 or args.timeout <= 0:
        raise ValueError('Invalid port or timeout')
    if any(c in args.ip for c in '/?#@'):
        raise ValueError('Use an IP address or hostname, not a URL')
    password = args.password or os.environ.get('ZTE_FACTORY_PASSWORD')
    if args.ask_password:
        password = getpass.getpass('Factory password: ')
    if password is None:
        # Same embedded factory credential observed in the supplied EXE and upstream.
        password = 'nE%jA@5b'
    cls = WebFacSerial if args.serial else WebFacTelnet
    host = f'[{args.ip}]' if ':' in args.ip and not args.ip.startswith('[') else args.ip
    tool = cls(host, args.port, args.user, password)
    trace = []
    tool.S.close()
    tool.S = DirectSession(args.timeout, trace)
    result = {'target': args.ip, 'port': args.port, 'profile': args.profile,
              'action': args.action, 'service': 'serial' if args.serial else 'telnet',
              'success': False, 'trace': trace}
    try:
        # This resets the HTTP factory handshake state, not device configuration.
        tool.reset()
        tool.requestFactoryMode()
        version = tool.sendSq()
        result['protocol_version'] = version
        if version not in (1, 2):
            raise RuntimeError('Factory handshake unsupported or rejected; no open/close request sent')
        if version == 2 and not tool.sendInfo():
            raise RuntimeError('Factory device-info step rejected')
        if args.profile == 'exe':
            auth = f'CheckLoginAuth.gch?time{int(time.monotonic()) % 1000}&user={args.user}&pass={password}'
        else:
            auth = f'CheckLoginAuth.gch?version50&user={args.user}&pass={password}'
        auth_result = encrypted_exchange(tool, auth)
        if auth_result != b'FactoryMode.gch':
            raise RuntimeError('Factory authentication not confirmed; stopped without trying more passwords')
        result['authenticated'] = True
        if args.serial:
            if not tool.serialSlience(args.action):
                raise RuntimeError('Serial control rejected')
            result['success'] = True
        else:
            if args.action == 'close':
                command = 'FactoryMode.gch?close'
            elif args.profile == 'exe':
                command = f'FactoryMode.gch?time{int(time.monotonic()) % 1000}&mode=2&user='
            else:
                command = 'FactoryMode.gch?mode=2&user=notused'
            value = encrypted_exchange(tool, command)
            if not value:
                raise RuntimeError('Factory-mode operation failed')
            text = value.decode('utf-8', errors='strict')
            if not text.startswith('FactoryModeAuth.gch?'):
                raise RuntimeError('Unexpected factory-mode response; success not confirmed')
            parsed = parse_qs(text.split('?', 1)[1], keep_blank_values=True)
            if args.action == 'open':
                if not parsed.get('user', [''])[0] or not parsed.get('pass', [''])[0]:
                    raise RuntimeError('Response did not contain Telnet credentials')
                result['telnet_username'] = parsed['user'][0]
                result['telnet_password'] = parsed['pass'][0]
            result['success'] = True
    except (requests.RequestException, ValueError, RuntimeError, UnicodeError) as exc:
        result['error'] = str(exc)
    finally:
        tool.S.close()
    return result


def main():
    args = parser().parse_args()
    diagnostics = io.StringIO()
    with contextlib.redirect_stdout(diagnostics):
        result = execute(args)
    result['diagnostics'] = diagnostics.getvalue().strip()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
            f.write('\n')
        shown = dict(result)
        if 'telnet_password' in shown:
            shown['telnet_password'] = '(saved in result file)'
        print(json.dumps(shown, ensure_ascii=False, indent=2))
        print(f'Result saved: {args.output}')
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    sys.exit(main())
