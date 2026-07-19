#!/usr/bin/env python3
"""FieldNotes usage report service (python stdlib only).

Listens on 127.0.0.1:19002 behind the C edge proxy. Renders small usage
reports; operators may pass a custom `tpl` format template to /report/daily.
"""

import json
import os
import re
import http.server
from datetime import datetime
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, '..', 'data'))
PORT = 19002


class ReportConfig:
    """Signing key for report URLs and rendering defaults."""
    SECRET = os.environ.get('FN_REPORT_SECRET', 'rpt-sign-9f2e7c41')

    def __init__(self):
        self.title = 'FieldNotes usage'
        self.refresh_seconds = 60


CFG = ReportConfig()
DEFAULT_TPL = '{config.title} -- {date}: {users} users, {notes} notes'

# Reject templates that look like they're trying to run code.
BLOCKED = ('import', 'os.', 'eval', 'exec', 'open', 'system')


def count_users():
    try:
        with open(os.path.join(DATA, 'users.json')) as f:
            return len(json.load(f))
    except Exception:
        return 0


def count_notes():
    total = 0
    notes_dir = os.path.join(DATA, 'notes')
    if os.path.isdir(notes_dir):
        for name in os.listdir(notes_dir):
            try:
                with open(os.path.join(notes_dir, name)) as f:
                    total += len(json.load(f))
            except Exception:
                pass
    return total


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'FieldNotesReport/1.0'

    def _send(self, code, body, ctype='text/plain'):
        data = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)

        if u.path == '/report/health':
            return self._send(200, '{"ok":true}', 'application/json')

        if u.path == '/report/daily':
            tpl = q.get('tpl', [DEFAULT_TPL])[0]
            if len(tpl) > 240:
                return self._send(400, 'template too long\n')
            low = tpl.lower()
            if any(b in low for b in BLOCKED):
                return self._send(403, 'template rejected\n')
            try:
                out = tpl.format(
                    config=CFG,
                    date=datetime.now().strftime('%Y-%m-%d %H:%M'),
                    users=count_users(),
                    notes=count_notes(),
                )
            except Exception as e:
                return self._send(400, 'bad template: %s\n' % e)
            return self._send(200, out + '\n')

        return self._send(404, 'not found\n')

    def log_message(self, fmt, *args):
        pass


if __name__ == '__main__':
    http.server.HTTPServer(('127.0.0.1', PORT), Handler).serve_forever()
