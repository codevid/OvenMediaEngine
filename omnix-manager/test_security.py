import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
from werkzeug.security import generate_password_hash
import app
import control

class SecurityTests(unittest.TestCase):
    def test_bounds(self):
        for bad in ('nan','inf','0','11','3.5'):
            with self.assertRaises(ValueError):
                app.validate({'segment':bad,'chunk':'0.5','count':'3'})
            with self.assertRaises(ValueError):
                control.validated({'segment':bad,'chunk':'0.5','count':'3'})
    def test_good(self):
        self.assertEqual(app.validate({'segment':'3','chunk':'0.5','count':'3'}),{'segment':3,'chunk':0.5,'count':3})
    def test_xml_entity(self):
        with self.assertRaises(ValueError):
            control.parse(b'<!DOCTYPE Server [<!ENTITY x "test">]><Server version="8"/>')
    def test_schema(self):
        with self.assertRaises(ValueError):
            control.parse(b'<Server version="7"/>')
    def test_auth_and_csrf(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'password.hash').write_text(generate_password_hash('test-only-password'))
            (p/'origin').write_text('https://example.org')
            (p/'csrf').write_text('test-token')
            import base64
            auth='Basic '+base64.b64encode(b'admin:test-only-password').decode()
            with patch.object(app,'ETC',p):
                client=app.app.test_client()
                self.assertEqual(client.get('/manager/').status_code,401)
                self.assertEqual(client.post('/manager/draft',headers={'Authorization':auth}).status_code,403)
                self.assertEqual(client.post('/manager/draft',headers={'Authorization':auth,'Origin':'https://evil.example'},data={'csrf':'test-token'}).status_code,403)
                self.assertEqual(client.post('/manager/draft',headers={'Authorization':auth,'Origin':'https://example.org'},data={'csrf':'wrong'}).status_code,403)
if __name__=='__main__': unittest.main()
