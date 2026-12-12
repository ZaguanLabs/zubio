"""Negative controls for comparison evidence, using synthetic HTTP endpoints only."""
import copy
import importlib.util
import json
from pathlib import Path
import socketserver
import threading
import unittest

SPEC = importlib.util.spec_from_file_location('php_comparison',
    Path(__file__).resolve().parents[1] / 'compare_php_backends.py')
comparison = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(comparison)


class ComparisonTests(unittest.TestCase):
    def profiles(self):
        value = {'profile': {'version': '8.5.fixture', 'zend': 'fixture', 'sapi': 'zubio', 'modules': ['session'],
            'ini': {'memory_limit': '128M'}, 'opcache': False,
            'apis': {'fastcgi_finish_request': False}}, 'form': {'value': 'expected'}}
        right = copy.deepcopy(value)
        right['profile']['sapi'] = 'fpm-fcgi'
        right['profile']['modules'].append('cgi-fcgi')
        return value, right

    def test_build_or_ini_mismatch_prevents_timing(self):
        for key, value in [('version', '8.4.fixture'), ('modules', ['other']),
                           ('ini', {'memory_limit': 'unlimited'}), ('opcache', True)]:
            with self.subTest(key=key):
                left, right = self.profiles()
                right['profile'][key] = value
                with self.assertRaisesRegex(RuntimeError, 'refusing a performance comparison'):
                    comparison.compare(left, right)

    def test_application_difference_is_retained(self):
        left, right = self.profiles()
        right['form']['value'] = 'wrong'
        difference = comparison.compare(left, right)
        self.assertEqual(difference['form']['fpm']['value'], 'wrong')

    def test_sapi_api_difference_remains_visible(self):
        left, right = self.profiles()
        right['profile']['apis']['fastcgi_finish_request'] = True
        self.assertFalse(comparison.compare(left, right))
        self.assertNotEqual(left['profile']['apis'], right['profile']['apis'])

    def test_wrong_body_status_and_truncated_responses_are_failures(self):
        for wire in [b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong',
                     b'HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n',
                     b'HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort']:
            with self.subTest(wire=wire):
                class Handler(socketserver.BaseRequestHandler):
                    def handle(self):
                        self.request.recv(4096)
                        self.request.sendall(wire)
                with socketserver.TCPServer(('127.0.0.1', 0), Handler) as server:
                    task = threading.Thread(target=server.handle_request)
                    task.start()
                    try:
                        with self.assertRaises(Exception):
                            comparison.workload(server.server_address[1], 'trivial', 1, b'expected')
                    finally:
                        task.join(timeout=3)
                        self.assertFalse(task.is_alive())


if __name__ == '__main__':
    unittest.main()
