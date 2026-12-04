"""Bounded Telnet transport and fixed read-only diagnostics for the local UI."""
import base64
import re
import select
import socket
import time
import uuid


class Telnet:
    def __init__(self, host, username, password, timeout=8):
        self.sock = socket.create_connection((host, 23), timeout=timeout)
        self.sock.setblocking(False)
        self.timeout = timeout
        self.pending = bytearray()
        self.buffer = bytearray()
        try:
            self.expect(rb'(?i)(?:login|username)\s*:\s*$', timeout)
            self.send(username)
            self.expect(rb'(?i)password\s*:\s*$', timeout)
            self.send(password)
            reply = self.expect(rb'(?im)(?:^[^\r\n]{0,100}[#$>]\s*$|login incorrect|authentication failed|login\s*:)', timeout)
            if re.search(rb'(?i)(incorrect|failed|login\s*:)', reply):
                raise RuntimeError('Telnet 登录失败，请核对凭据')
        except Exception:
            self.close()
            raise

    def close(self):
        self.sock.close()

    def send(self, line):
        if '\r' in line or '\n' in line:
            raise ValueError('Invalid line break in Telnet input')
        self.sock.sendall(line.encode() + b'\r\n')

    def feed(self, data):
        self.pending.extend(data)
        b, i = self.pending, 0
        while i < len(b):
            if b[i] != 255:
                self.buffer.append(b[i]); i += 1; continue
            if i + 1 >= len(b):
                break
            cmd = b[i + 1]
            if cmd == 255:
                self.buffer.append(255); i += 2
            elif cmd in (251, 252, 253, 254):
                if i + 2 >= len(b):
                    break
                opt = b[i + 2]
                if cmd == 253:
                    self.sock.sendall(bytes([255, 252, opt]))
                elif cmd == 251:
                    self.sock.sendall(bytes([255, 253 if opt in (1, 3) else 254, opt]))
                i += 3
            elif cmd == 250:
                end = b.find(b'\xff\xf0', i + 2)
                if end < 0:
                    break
                i = end + 2
            else:
                i += 2
        del b[:i]

    def expect(self, pattern, timeout=None, limit=12 * 1024 * 1024):
        deadline = time.monotonic() + (timeout or self.timeout)
        while time.monotonic() < deadline:
            match = re.search(pattern, bytes(self.buffer))
            if match:
                data = bytes(self.buffer[:match.end()]); del self.buffer[:match.end()]
                return data
            if len(self.buffer) > limit:
                raise RuntimeError('设备返回内容超过读取限制')
            ready, _, _ = select.select([self.sock], [], [], max(0, deadline-time.monotonic()))
            if ready:
                data = self.sock.recv(65536)
                if not data:
                    raise RuntimeError('设备关闭了 Telnet 连接')
                self.feed(data)
        raise TimeoutError('等待设备响应超时')

    def run(self, command, timeout=12):
        token = '__ZTE_' + uuid.uuid4().hex + '__'
        self.buffer.clear()
        self.send("printf '\\n" + token + "BEGIN\\n'; " + command +
                  "; printf '\\n" + token + "END:%s\\n' \"$?\"")
        end = rb'\r?\n' + token.encode() + rb'END:(\d+)\r?\n'
        data = self.expect(end, timeout)
        begin = re.search(rb'\r?\n' + token.encode() + rb'BEGIN\r?\n', data)
        finish = re.search(end, data)
        if not begin or not finish:
            raise RuntimeError('无法识别设备输出边界')
        return {'code': int(finish.group(1)),
                'text': data[begin.end():finish.start()].replace(b'\r\n', b'\n').decode('utf-8', errors='replace')}


READ_GROUPS = {
    'system': [
        ('内核', 'uname -a'),
        ('运行时间', 'cat /proc/uptime'),
        ('启动参数', 'cat /proc/cmdline'),
        ('串口控制台', 'cat /proc/consoles'),
        ('串口开关值', 'cat /proc/serial'),
        ('串口登录配置', 'cat /etc/inittab'),
        ('Flash 分区', 'cat /proc/mtd'),
        ('挂载状态', 'cat /proc/mounts'),
    ],
    'identity': [('SN / MAC 身份表', 'setmac show2'),
                 ('设备信息', 'sendcmd 1 DB p DevInfo'),
                 ('PON 配置', 'sendcmd 1 DB p GPONCFG')],
    'network': [('网卡状态', 'ifconfig -a'), ('路由表', 'route -n'),
                ('LAN 配置', 'sendcmd 1 DB p LAND')],
    'config': [('用户配置目录', 'ls -ln /userconfig/cfg'),
               ('Telnet 配置', 'sendcmd 1 DB p TelnetCfg')],
}


def collect(host, user, password, group):
    if group not in READ_GROUPS:
        raise ValueError('未知信息分组')
    session = Telnet(host, user, password)
    output = []
    try:
        for title, command in READ_GROUPS[group]:
            result = session.run(command)
            output.append({'title': title, 'command': command, **result})
    finally:
        session.close()
    return output


def backup_config(host, user, password, path):
    # Only regular named configuration files in the known user-config directory.
    if not re.fullmatch(r'/userconfig/cfg/[A-Za-z0-9_.-]+', path):
        raise ValueError('只支持 /userconfig/cfg/ 下的单个配置文件')
    session = Telnet(host, user, password)
    try:
        size = session.run(f"wc -c < '{path}'")
        if size['code'] or not size['text'].strip().isdigit():
            raise RuntimeError('无法读取文件大小')
        count = int(size['text'].strip())
        if not 0 < count <= 4 * 1024 * 1024:
            raise RuntimeError('只支持 1 字节至 4 MiB 的配置文件')
        encoded = session.run(f"base64 '{path}'", timeout=45)
        if not encoded['code']:
            data = base64.b64decode(''.join(encoded['text'].split()), validate=True)
        else:
            encoded = session.run("hexdump -v -e '1/1 \"%02x\"' '" + path + "'", timeout=45)
            if encoded['code']:
                encoded = session.run(f"od -An -v -tx1 '{path}'", timeout=45)
            if encoded['code']:
                raise RuntimeError('设备缺少 base64 / hexdump / od，无法可靠传输配置文件')
            data = bytes.fromhex(encoded['text'])
        if len(data) != count:
            raise RuntimeError('备份字节数校验失败')
        return data
    finally:
        session.close()
