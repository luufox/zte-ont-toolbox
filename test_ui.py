"""Tests for local UI request isolation and read-only binary transfer."""
import json
import threading
import unittest
from unittest.mock import patch

import requests

import device
import ui_server as ui


class LocalServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ui.ThreadingHTTPServer(('127.0.0.1', 0), ui.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f'http://127.0.0.1:{cls.server.server_port}'
        cls.client = requests.Session(); cls.client.trust_env = False

    @classmethod
    def tearDownClass(cls):
        cls.client.close(); cls.server.shutdown(); cls.server.server_close()

    def test_state_needs_token_and_never_returns_password(self):
        ui.STATE['credentials'] = {'host': '192.0.2.10', 'username': 'test', 'password': 'private-test-password'}
        self.assertEqual(self.client.get(self.url + '/api/state').status_code, 403)
        r = self.client.get(self.url + '/api/state', headers={'X-ZTE-Token': ui.TOKEN})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('private-test-password', r.text)

    def test_cross_origin_and_host_rejected_before_action(self):
        with patch.object(ui, 'action') as action:
            r = self.client.post(self.url + '/api/factory', json={}, headers={
                'X-ZTE-Token': ui.TOKEN, 'Origin': 'http://unrelated.example'})
            self.assertEqual(r.status_code, 403); action.assert_not_called()
        self.assertEqual(self.client.get(self.url, headers={'Host': 'unrelated.example'}).status_code, 403)

    def test_saved_credentials_do_not_follow_target_change(self):
        ui.STATE['credentials'] = {'host': '192.0.2.10', 'username': 'test', 'password': 'private-test-password'}
        with self.assertRaises(ValueError):
            ui.credentials({'host': '192.0.2.11', 'use_saved': True})

    def test_redaction_keeps_identity_but_hides_secrets(self):
        text = 'GPONPWD[ID: 2178] is set to secret\nMAC1[ID: 256] is set to 02:00:00:00:00:01\n<DM name="TS_UPwd" val="hidden"/>'
        redacted = ui.redact(text)
        self.assertNotIn('secret', redacted); self.assertNotIn('hidden', redacted)
        self.assertIn('02:00:00:00:00:01', redacted)

    def test_backup_rejects_unrestricted_path(self):
        with patch.object(device, 'Telnet') as telnet:
            with self.assertRaises(ValueError):
                device.backup_config('192.0.2.10', 'u', 'p', '/etc/shadow')
            telnet.assert_not_called()

    def test_hex_backup_fallback_and_length_check(self):
        with patch.object(device, 'Telnet') as telnet:
            telnet.return_value.run.side_effect = [
                {'code': 0, 'text': '4'}, {'code': 127, 'text': 'not found'},
                {'code': 0, 'text': '0001feff'}]
            data = device.backup_config('192.0.2.10', 'u', 'p', '/userconfig/cfg/db_user_cfg.xml')
            self.assertEqual(data, bytes([0, 1, 254, 255]))
            telnet.return_value.close.assert_called_once()
        with patch.object(device, 'Telnet') as telnet:
            telnet.return_value.run.side_effect = [
                {'code': 0, 'text': '4'}, {'code': 0, 'text': 'AAE='}]
            with self.assertRaisesRegex(RuntimeError, '字节数'):
                device.backup_config('192.0.2.10', 'u', 'p', '/userconfig/cfg/db_user_cfg.xml')


if __name__ == '__main__':
    unittest.main()
