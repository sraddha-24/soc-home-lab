"""Run with python3 -m unittest -v. Only 127.0.0.1 and a temporary directory are used."""
from contextlib import redirect_stdout
from datetime import timedelta, datetime
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler
import xml.etree.ElementTree as ET

import lab

class TestKit(unittest.TestCase):
    def test_browser_flow(self):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            path = Path(folder)/'preview.jsonl'
            with lab.make_server('preview', path, False, 0) as srv:
                thread = Thread(target=srv.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f'http://127.0.0.1:{srv.server_port}'
                    opener = build_opener(ProxyHandler({}))
                    for suffix in ['/', *lab.ROUTES, '/unknown', '/drill/A11', '/drill/A07?x']:
                        try:
                            r = opener.open(base+suffix, timeout=5)
                        except HTTPError as err:
                            r = err
                        with r:
                            expected = 403 if suffix=='/staff' else 200 if suffix=='/' or suffix in lab.ROUTES else 404
                            self.assertEqual(r.status, expected)
                            self.assertTrue(r.read())
                finally:
                    srv.shutdown()
                    thread.join(timeout=5)
            self.assertEqual(lab.report(path), (16,14,1))
            rows = [json.loads(s) for s in path.read_text().splitlines()]
            self.assertTrue(all(e['client']==lab.LOCAL and e['mode']=='preview' for e in rows))
            self.assertEqual(len({e['uid'] for e in rows}),16)
            self.assertEqual(rows[1]['http_reply'],403)
            self.assertEqual(rows[1]['evidence'],'observed')
            self.assertTrue(all(r['evidence']=='synthetic' for r in rows[2:]))

    def test_containment(self):
        status,_,rows=lab.route('/health',lab.KALI,'live',True)
        self.assertEqual(status,403)
        self.assertEqual(rows[0]['result'],'success')
        self.assertEqual(rows[0]['action'],'containment')
        self.assertEqual(lab.route('/health',lab.WEB,'live',True)[0],200)
        self.assertEqual(lab.route('/health',lab.KALI,'live',False)[0],200)
        self.assertEqual(lab.route('/staff',lab.KALI,'live',False)[0],403)
        self.assertEqual(lab.route('/drill/A07',lab.KALI,'live',False)[2][-1]['result'],'success')

    def test_correlation_bounds(self):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            for field,value in [('actor','someone-else'),('client',lab.WEB),('run','another-run'),('utc',None)]:
                path=Path(folder)/field
                rows=lab.events('A07',lab.KALI,'replay')
                if field=='utc':
                    value=(datetime.fromisoformat(rows[0]['utc'].replace('Z','+00:00'))+timedelta(seconds=61)).isoformat()
                rows[-1][field]=value
                lab.append_rows(path,rows)
                self.assertEqual(lab.report(path),(6,5,0))

    def report_rows(self, rows):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            path = Path(folder) / "review.jsonl"
            lab.append_rows(path, rows)
            return lab.report(path)

    def test_replayed_failure_cannot_create_a_sequence(self):
        events = lab.events("A07", lab.KALI, "replay")
        four = events[:4]
        success = events[-1]
        self.assertEqual(self.report_rows(four + [four[-1], success]), (5, 4, 0))
        self.assertEqual(self.report_rows(events + events), (6, 5, 1))

    def test_conflicting_uid_is_reported(self):
        event = lab.events("A07", lab.KALI, "replay")[0]
        conflict = dict(event, result="success")
        with self.assertRaisesRegex(ValueError, "Bad row 2.*conflicting.*row 1"):
            self.report_rows([event, conflict])

    def test_invalid_uid_is_reported(self):
        event = lab.events("A07", lab.KALI, "replay")[0]
        for uid in (None, "  ", 123):
            with self.subTest(uid=uid), self.assertRaisesRegex(ValueError, "Bad row 1.*uid"):
                self.report_rows([dict(event, uid=uid)])

    def test_exact_sixty_second_window(self):
        events = lab.events("A07", lab.KALI, "replay")
        start = datetime.fromisoformat(events[0]["utc"].replace("Z", "+00:00"))
        events[-1]["utc"] = (start + timedelta(seconds=60)).isoformat()
        self.assertEqual(self.report_rows(events), (6, 5, 1))

    def test_fixtures(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lab.report(lab.EXAMPLE),(16,14,1))
        for f in (Path(__file__).parent/'wazuh').glob('*.xml'):
            ET.parse(f)
        for k,r in [('positive','failure'),('negative','success')]:
            event=json.loads((lab.EXAMPLE.parent/(k+'.json')).read_text())
            self.assertEqual(event['result'],r)

if __name__=='__main__':
    unittest.main()
