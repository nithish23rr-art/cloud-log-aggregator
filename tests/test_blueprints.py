import io, os, sys, unittest
os.environ.setdefault('NEXUS_DEMO_KEYS', '1')          # demo API keys for tests only
os.environ.pop('ANTHROPIC_API_KEY', None)              # tests must never call the real AI
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))
from flask import Flask
from flask_login import LoginManager
from compliance import compliance_bp
from alert_gateway import alert_gateway_bp
import alert_gateway
from log_hub import log_hub_bp
from intelligent_log_analyzer import IntelligentLogAnalyzer
from log_parser import parse_line, categorize, mask_secrets

HUB = {'X-API-Key': 'nexus_comp_a_key_123'}


class BlueprintTests(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.config['SECRET_KEY'] = 'test'
        app.config['LOGIN_DISABLED'] = True            # compliance_bp uses @login_required
        LoginManager().init_app(app)
        for bp in (compliance_bp, alert_gateway_bp, log_hub_bp):
            app.register_blueprint(bp)
        self.c = app.test_client()

    def test_upload_requires_key(self):
        self.assertEqual(self.c.post('/api/v3/hub/ingest').status_code, 401)

    def test_upload_categorises(self):
        data = b"INFO ok\nERROR bad\nFATAL boom\nUNAUTHORIZED x\n\n"
        r = self.c.post('/api/v3/hub/ingest', headers=HUB, content_type='multipart/form-data',
                        data={'file': (io.BytesIO(data), 'a.log')})
        j = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(j['total_logs_analyzed'], 4)
        self.assertEqual(j['category_summary']['critical'], 1)
        self.assertEqual(j['category_summary']['security'], 1)
        self.assertFalse(j['ai_used'])                 # no API key -> rules only

    def test_pull_real_sample_log(self):
        j = self.c.post('/api/v3/hub/pull', headers=HUB).get_json()
        self.assertEqual(j['total_logs_analyzed'], 7)
        self.assertEqual(j['category_summary']['critical'], 1)   # "Payment service crashed"
        self.assertEqual(j['category_summary']['security'], 1)   # UNAUTHORIZED access

    def test_pull_bad_key_and_no_source(self):
        self.assertEqual(self.c.post('/api/v3/hub/pull', headers={'X-API-Key': 'x'}).status_code, 401)
        r = self.c.post('/api/v3/hub/pull', headers={'X-API-Key': 'nexus_comp_b_key_456'})
        self.assertEqual(r.status_code, 404)

    def test_analyzer_both_formats(self):
        p = parse_line('[2026-01-01 10:00] [ERROR] [DB] connection lost')
        self.assertEqual((p['severity'], p['tag'], p['message']), ('ERROR', 'DB', 'connection lost'))
        p = IntelligentLogAnalyzer.parse_log_line('[2026-01-01] [CRITICAL] crash')
        self.assertEqual(p['severity'], 'CRITICAL')
        # the REAL log format used by company_logs (this used to fall into RAW/INFO)
        p = parse_line('2026-11-19 10:04:12 CRITICAL Payment service crashed')
        self.assertEqual((p['severity'], p['timestamp']), ('CRITICAL', '2026-11-19 10:04:12'))
        p = parse_line('2026-11-19 10:03:47 UNAUTHORIZED access attempt from 10.0.0.77')
        self.assertEqual(p['severity'], 'SECURITY')
        self.assertEqual(parse_line('plain text')['tag'], 'RAW')

    def test_no_false_security_on_author(self):
        self.assertEqual(categorize('author updated the readme')[0], 'OTHER')

    def test_mask_secrets(self):
        self.assertEqual(mask_secrets('login password=abc123 ok'), 'login password=* ok')
        self.assertNotIn('sk-1', mask_secrets('api_key=sk-1234'))

    def test_alert_sends_one_digest(self):
        sent = []
        alert_gateway.send_mail = lambda *a, **k: sent.append(a) or (True, 'sent')
        alert_gateway.ALERT_KEYS['t'] = {'email': 'dev@example.com', 'role': 'ADMIN'}
        alert_gateway.ENTERPRISE_API_KEYS = alert_gateway.ALERT_KEYS
        logs = ['2026-11-19 10:04:12 CRITICAL boom'] * 5 + ['INFO fine']
        r = self.c.post('/api/v3/ingest', headers={'X-API-Key': 't'}, json={'logs': logs})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['developer_notified'], 'dev@example.com')
        import time; time.sleep(0.3)
        self.assertEqual(len(sent), 1)                 # 5 critical logs -> ONE mail, not 5

    def test_ai_enrichment_is_added_and_falls_back(self):
        import log_hub
        orig = log_hub.classify_batch
        try:
            log_hub.classify_batch = lambda lines: {0: {'category': 'ERROR', 'team': 'Database',
                                                        'confidence': 0.9, 'reason': 'db down', 'fix': 'restart db'}}
            r = log_hub.build_report(['weird line nobody knows'], 'C')
            row = r['categorized_data']['ERROR'][0]          # OTHER + confident AI -> re-labelled
            self.assertEqual((row['team'], r['ai_used']), ('Database', True))
            log_hub.classify_batch = lambda lines: {}        # AI down -> rules only, no crash
            r = log_hub.build_report(['weird line nobody knows'], 'C')
            self.assertEqual((r['category_summary']['other'], r['ai_used']), (1, False))
        finally:
            log_hub.classify_batch = orig

    def test_csv_export(self):
        self.c.application.config["LOGIN_DISABLED"] = True
        self.c.application.login_manager.user_loader(lambda uid: None)  # disable login for this test
        r = self.c.post('/api/v3/reports/export-csv', json={'logs': [{'timestamp': 't', 'severity': 'INFO',
                        'tag': 'x', 'message': 'm', 'threat_score': 1}]})
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'Timestamp,Severity', r.data)


if __name__ == "__main__":
    unittest.main()