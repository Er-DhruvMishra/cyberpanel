"""Website update e-mails ("Send updates about this website to this email"): the subscription made
by the creation checkbox, the creation report, the down threshold, attack and resource detection,
the monthly summary, guarded event hooks, unsubscribe tokens, ownership and the pages.

No e-mail leaves the test: sites.sendmail and the notification centre's channel delivery are
replaced in every test."""
import calendar
import json
import os
import re
import tempfile
import time
from types import SimpleNamespace
from unittest import mock

from django.test import RequestFactory, SimpleTestCase

from universalAddons.notify import service, sitecheck, sitehooks, sites, siteviews
from universalAddons.tests import helpers
from universalAddons.uptime import service as uptime

HOST = 'panel.example.net'


class Store(SimpleTestCase):
    """A private notify store, a private uptime database, a fixed host name and no real mail."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.mails = []
        for target, value in ((service, {'NOTIFY_DIR': os.path.join(self.dir, 'notify')}),
                              (uptime, {'DB_PATH': os.path.join(self.dir, 'uptime', 'uptime.sqlite3')})):
            for name, new in value.items():
                patcher = mock.patch.object(target, name, new)
                patcher.start()
                self.addCleanup(patcher.stop)
        for patcher in (mock.patch.object(service, 'hostname', return_value=HOST),
                        mock.patch.object(sites, 'sendmail', side_effect=lambda address, mail: self.mails.append(
                            (address, mail))),
                        mock.patch.object(service, 'deliver', side_effect=AssertionError('no channel delivery')),
                        mock.patch.object(service, 'send_email', side_effect=AssertionError('no e-mail'))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def active(self, domain='mine.example.com', email='owner@example.org', **extra):
        return sites.subscribe(domain, email, owner_id=7, website_id=11, **extra)

    @staticmethod
    def text_of(mail):
        return mail.get_body(('plain',)).get_content()

    @staticmethod
    def html_of(mail):
        return mail.get_body(('html',)).get_content()


# ----------------------------------------------------------------------------- creation checkbox

def website_data(**extra):
    return dict(domainName='owned.example', adminEmail='admin@example.test', phpSelection='PHP 8.3',
                package='Default', websiteOwner='admin', openBasedir=1, **extra)


class CreationCheckbox(Store):
    def setUp(self):
        super().setUp()
        from websiteFunctions.test_wordpress_entitlements import load_wordpress_manager, Response
        self.manager, self.ns, self.services = load_wordpress_manager()
        self.Response = Response
        acl = self.services['ACLManager']
        acl.loadedACL.return_value = {'admin': 1}
        acl.checkOwnership.return_value = 1
        acl.currentContextPermission.return_value = 1
        acl.checkOwnerProtection.return_value = 1
        self.services['Administrator'].objects.get.return_value = SimpleNamespace(pk=7, userName='admin', defaultSite=1)
        self.services['Websites'].objects.get.side_effect = LookupError('no collision')
        self.services['validators'].domain.return_value = True
        self.services['validators'].email.side_effect = lambda value: '@' in value
        self.services['virtualHostUtilities'].cyberPanel = '/usr/local/CyberCP'
        for target, value in (('plogical.statusUtilities.create_status_file', '/home/cyberpanel/123456'),
                              ('freeSubdomains.service.load_config', {'enabled': False, 'base': ''})):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def create(self, **extra):
        response = self.manager().submitWebsiteCreation(7, website_data(**extra))
        return json.loads(response.content)

    def test_ticked_box_stores_a_pending_subscription(self):
        result = self.create(notifyUpdates=1)
        self.assertEqual(result['createWebSiteStatus'], 1, result)
        record = sites.load('owned.example')
        self.assertEqual((record['status'], record['email'], record['owner_id'], record['kind']),
                         ('pending', 'admin@example.test', 7, 'website'))
        self.assertEqual(record['pending']['status_path'], '/home/cyberpanel/123456')
        self.assertTrue(record['pending']['ssl_requested'])
        self.assertTrue(record['nonce'])
        self.services['ProcessUtilities'].popenExecutioner.assert_called_once()

    def test_unticked_box_and_old_callers_store_nothing(self):
        self.assertEqual(self.create(notifyUpdates=0)['createWebSiteStatus'], 1)
        self.assertEqual(self.create()['createWebSiteStatus'], 1)   # API callers without the field
        self.assertIsNone(sites.load('owned.example'))

    def test_api_notify_email_is_the_recipient_and_is_validated(self):
        self.assertEqual(self.create(notifyEmail='ops@example.org')['createWebSiteStatus'], 1)
        self.assertEqual(sites.load('owned.example')['email'], 'ops@example.org')
        self.services['ProcessUtilities'].reset_mock()
        result = self.create(notifyUpdates=1, notifyEmail='not-an-address')
        self.assertEqual((result['createWebSiteStatus'], result['error_message']), (0, 'Invalid notification email.'))
        self.services['ProcessUtilities'].popenExecutioner.assert_not_called()

    def test_a_failing_store_never_stops_the_creation(self):
        with mock.patch.object(sites, 'subscribe', side_effect=OSError('disk full')):
            self.assertEqual(self.create(notifyUpdates=1)['createWebSiteStatus'], 1)
        self.services['ProcessUtilities'].popenExecutioner.assert_called_once()

    def test_child_domain_box_uses_the_main_websites_address(self):
        self.services['Websites'].objects.get.side_effect = None
        self.services['Websites'].objects.get.return_value = SimpleNamespace(adminEmail='site@example.org', admin_id=9)
        data = dict(masterDomain='owned.example', domainName='shop.owned.example', phpSelection='PHP 8.3',
                    path='shop', openBasedir=1, notifyUpdates=1)
        result = json.loads(self.manager().submitDomainCreation(7, data).content)
        self.assertEqual(result['createWebSiteStatus'], 1, result)
        record = sites.load('shop.owned.example')
        self.assertEqual((record['email'], record['kind'], record['master'], record['owner_id']),
                         ('site@example.org', 'child', 'owned.example', 9))

    def test_provisioning_api_passes_notify_email(self):
        from provisioning import accounts
        with mock.patch('websiteFunctions.website.WebsiteManager') as manager:
            manager.return_value.submitWebsiteCreation.return_value = self.Response(json.dumps(
                {'createWebSiteStatus': 1, 'tempStatusPath': '/home/cyberpanel/1'}))
            accounts.create_website(SimpleNamespace(pk=1), SimpleNamespace(userName='bob'), 'a.example',
                                    SimpleNamespace(packageName='Default'), None, 'bob@example.org', 'ops@example.org')
            data = manager.return_value.submitWebsiteCreation.call_args[0][1]
            self.assertEqual((data['notifyUpdates'], data['notifyEmail']), (1, 'ops@example.org'))
            accounts.create_website(SimpleNamespace(pk=1), SimpleNamespace(userName='bob'), 'a.example',
                                    SimpleNamespace(packageName='Default'), None, 'bob@example.org')
            self.assertNotIn('notifyEmail', manager.return_value.submitWebsiteCreation.call_args[0][1])

    def test_templates_and_scripts(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        templates = os.path.join(root, 'websiteFunctions', 'templates', 'websiteFunctions')
        create = open(os.path.join(templates, 'createWebsite.html'), encoding='utf-8').read()
        self.assertIn('ng-model="notifyUpdates" ng-init="notifyUpdates=true"', create)
        self.assertIn('Send updates about this website to this email', create)
        self.assertLess(create.index('ng-model="adminEmail"'), create.index('id="notifyUpdates"'))
        self.assertIn('ng-init="notifyUpdates=true"', open(os.path.join(templates, 'createDomain.html'),
                                                             encoding='utf-8').read())
        for rel in ('websiteFunctions/static/websiteFunctions/websiteFunctions.js',
                    'static/websiteFunctions/websiteFunctions.js'):
            js = open(os.path.join(root, rel), encoding='utf-8').read()
            self.assertEqual(js.count('notifyUpdates: $scope.notifyUpdates === false ? 0 : 1'), 2, rel)
        versions = set()
        for directory in (templates, os.path.join(root, 'baseTemplate', 'templates', 'baseTemplate')):
            for name in os.listdir(directory):
                if not name.endswith('.html'):
                    continue
                text = open(os.path.join(directory, name), encoding='utf-8', errors='replace').read()
                versions.update(re.findall(r"websiteFunctions\.js' %\}\?v=\{\{ CP_VERSION \}\}([^\"]*)", text))
        self.assertEqual(versions, {'-20261214-sitenotify'})


# ----------------------------------------------------------------------------- creation report

INFO = {'domain': 'shop.example', 'kind': 'website', 'master': 'shop.example', 'owner': 'bob', 'package': 'Gold',
        'php': 'PHP 8.3', 'docroot': '/home/shop.example/public_html', 'ssl': 'pending',
        'nameservers': ['ns1.panel.example.net', 'ns2.panel.example.net'], 'mail_domain': True,
        'dkim': ['v=DKIM1; k=rsa; p=MIIBIjANBgkqh'], 'free_subdomain': '', 'ip': '203.0.113.5'}


class CreationReport(Store):
    def test_report_lists_what_was_created_with_links_and_no_secrets(self):
        title, text, page = sites.creation_report(INFO)
        self.assertEqual(title, 'Website created')
        for expected in ('shop.example', 'bob', 'Gold', 'PHP 8.3', '/home/shop.example/public_html',
                         'ns1.panel.example.net', 'mail.shop.example', 'default._domainkey.shop.example',
                         'v=DKIM1; k=rsa; p=MIIBIjANBgkqh', 'A     www.shop.example  ->  203.0.113.5',
                         'within 24 hours', 'https://%s:8090/' % HOST, 'https://%s:8090/websites/shop.example' % HOST,
                         'https://%s:8090/webmail/' % HOST):
            self.assertIn(expected, text)
        self.assertIn('<a href="https://%s:8090/websites/shop.example">' % HOST, page)
        self.assertNotRegex(text.lower(), r'password|secret|private key')
        issued = sites.creation_report(dict(INFO, ssl='issued', free_subdomain='shop.free.example'))[1]
        self.assertIn("Let's Encrypt certificate is installed", issued)
        self.assertIn('Free subdomain: shop.free.example', issued)
        self.assertNotIn('A     shop.example', issued)   # a free subdomain needs no records

    def test_email_has_prefix_sender_both_parts_and_unsubscribe(self):
        record = self.active('shop.example', 'owner@example.org')
        title, text, page = sites.creation_report(dict(INFO, docroot='/home/<b>'))
        mail = sites.build_message(record, title, text, 'info', page)
        self.assertEqual(mail['Subject'], '[IndiansCloud] shop.example: Website created')
        self.assertEqual(mail['From'], 'IndiansCloud <noreply@%s>' % HOST)
        self.assertEqual(mail['To'], 'owner@example.org')
        self.assertIn('/addons/site-notifications/unsubscribe/?t=', mail['List-Unsubscribe'])
        self.assertEqual(mail['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click')
        html = self.html_of(mail)
        self.assertIn('&lt;b&gt;', html)
        self.assertNotIn('/home/<b>', html)
        self.assertIn('Unsubscribe', html)
        self.assertIn('Unsubscribe: https://%s:8090/addons/site-notifications/unsubscribe/?t=' % HOST,
                      self.text_of(mail))
        token = re.search(r'\?t=([A-Za-z0-9_.-]+)', mail['List-Unsubscribe']).group(1)
        self.assertEqual(sites.check_token(token)[0], 'shop.example')

    def test_credentials_in_messages_are_redacted(self):
        record = self.active()
        mail = sites.build_message(record, 'Git deploy failed', 'fatal: https://bob:ghp_abcdefghijklmnopqrstuvwxyz123@'
                                   'github.com/x.git password=hunter2', 'warning')
        text = self.text_of(mail)
        self.assertNotIn('ghp_abcdefghijklmnopqrstuvwxyz123', text)
        self.assertNotIn('hunter2', text)

    def test_pending_subscription_becomes_active_and_reports_once(self):
        sites.subscribe('shop.example', 'owner@example.org', owner_id=7,
                        pending={'status_path': '/home/cyberpanel/1', 'ssl_requested': True}, now=1000)
        lookup = mock.Mock(return_value={'website_id': 11, 'child_id': None, 'owner_id': 7, 'kind': 'website',
                                         'master': 'shop.example', 'ssl': False})
        maker = mock.Mock(return_value=5)
        self.assertEqual(sites.process_pending(1060, lookup, lambda d, r: INFO, monitor_maker=maker), [])  # running
        self.assertTrue(sitehooks.ssl_result('shop.example', [2, 'self-signed', {'outcome': 'self_signed'}]))
        self.assertTrue(sitehooks.creation_finished('shop.example'))
        self.assertEqual(sites.process_pending(1120, lookup, lambda d, r: INFO, monitor_maker=maker), ['shop.example'])
        record = sites.load('shop.example')
        self.assertEqual((record['status'], record['website_id'], record['monitor_id']), ('active', 11, 5))
        self.assertEqual(record['pending']['ssl'], 'pending')
        self.assertEqual([m['Subject'] for _, m in self.mails], ['[IndiansCloud] shop.example: Website created'])
        self.assertEqual(self.mails[0][1]['Subject'], '[IndiansCloud] shop.example: Website created')
        self.assertEqual(sites.process_pending(1180, lookup, lambda d, r: INFO, monitor_maker=maker), [])
        # The creation report already said "SSL pending": the next daily retry stays quiet.
        sitehooks.ssl_result('shop.example', [2, 'self-signed', {'outcome': 'self_signed'}])
        sites.flush()
        self.assertEqual(len(self.mails), 1)
        sitehooks.ssl_result('shop.example', [1, 'None', {'outcome': 'issued'}])
        with mock.patch.object(sites, 'switch_https') as switch:
            sites.flush(lookup=lookup)
        switch.assert_called_once_with('shop.example')
        self.assertEqual(self.mails[-1][1]['Subject'], '[IndiansCloud] shop.example: SSL certificate issued')

    def test_failed_creation_drops_the_subscription(self):
        sites.subscribe('gone.example', 'a@example.org', pending={'status_path': ''}, now=0)
        sites.update_pending('gone.example', finished=1)
        sites.process_pending(2000, lambda domain: None, monitor_maker=mock.Mock())
        self.assertIsNone(sites.load('gone.example'))
        self.assertEqual(self.mails, [])


# ----------------------------------------------------------------------------- down threshold

class DownThreshold(Store):
    def setUp(self):
        super().setUp()
        self.db = uptime.connect(':memory:')
        self.addCleanup(self.db.close)
        self.monitor_id = uptime.save_site_monitor(self.db, 7, 'mine.example.com', https=True, down_minutes=5, now=0)
        self.db.execute('UPDATE monitors SET wait_ready = 0 WHERE id = ?', (self.monitor_id,))

    def run_checks(self, results, notifier, start=60):
        for index, ok in enumerate(results):
            result = {'ok': ok, 'ms': 90 if ok else None, 'error': '' if ok else 'HTTP 404', 'cert_expires': None}
            uptime.apply_result(self.db, uptime.get(self.db, self.monitor_id), result, start + 60 * index, notifier)

    def test_timed_state_machine(self):
        self.assertEqual(uptime.transition_timed('up', None, False, 100, 5), ('up', 100, None))
        self.assertEqual(uptime.transition_timed('up', 100, False, 399, 5), ('up', 100, None))
        self.assertEqual(uptime.transition_timed('up', 100, False, 400, 5), ('down', 100, 'down'))
        self.assertEqual(uptime.transition_timed('down', 100, False, 460, 5), ('down', 100, None))
        self.assertEqual(uptime.transition_timed('down', 100, True, 520, 5), ('up', None, 'up'))
        self.assertEqual(uptime.transition_timed('up', 100, True, 520, 5), ('up', None, None))

    def test_down_only_after_the_threshold_then_recovery(self):
        notifier = mock.Mock()
        self.run_checks([True, False, False, False, False, True], notifier)   # 4 minutes of failures
        self.assertEqual(notifier.call_count, 0)
        self.run_checks([False] * 6 + [True], notifier, start=600)             # 5 minutes: down, then up
        calls = notifier.call_args_list
        self.assertEqual([(c[1]['state'], c[1].get('recovery', False)) for c in calls], [('down', False), ('up', True)])
        self.assertEqual(calls[0][1]['site'], 'mine.example.com')
        self.assertEqual(calls[0][1]['site_event'], 'down')
        self.assertEqual(calls[0][0][1], 'uptime')
        self.assertIn('for 5 minutes', calls[0][0][3])
        self.assertIn('after 6 minutes down', calls[1][0][3])
        incident = uptime.incidents(self.db, self.monitor_id)[0]
        self.assertEqual((incident['started'], incident['ended']), (600, 960))

    def test_threshold_is_configurable(self):
        uptime.set_site_threshold(self.db, self.monitor_id, 'mine.example.com', 2)
        notifier = mock.Mock()
        self.run_checks([False, False, False], notifier)
        self.assertEqual(notifier.call_args[1]['state'], 'down')

    def test_waits_until_the_domain_is_live(self):
        self.db.execute('UPDATE monitors SET wait_ready = 1 WHERE id = ?', (self.monitor_id,))
        checker = mock.Mock(return_value={'ok': False, 'ms': None, 'error': 'timeout', 'cert_expires': None})
        notifier = mock.Mock()
        self.assertEqual(uptime.run_due(self.db, 1000, checker, notifier, local=set(), ready=lambda m, l: False), 0)
        row = uptime.get(self.db, self.monitor_id)
        self.assertEqual((row['wait_until'], row['state']), (1000 + uptime.READY_RECHECK, 'unknown'))
        self.assertIn('Waiting', row['last_error'])
        self.assertEqual(uptime.run_due(self.db, 1100, checker, notifier, local=set(), ready=lambda m, l: True), 0)
        self.assertEqual(uptime.run_due(self.db, 1400, checker, notifier, local=set(), ready=lambda m, l: True), 1)
        self.assertEqual(uptime.get(self.db, self.monitor_id)['wait_ready'], 0)
        checker.assert_called_once()

    def test_site_ready_by_dns_or_valid_https(self):
        monitor = uptime.get(self.db, self.monitor_id)
        here = lambda host, port, *a: [(2, 1, 6, '', ('203.0.113.5', port))]       # noqa: E731
        elsewhere = lambda host, port, *a: [(2, 1, 6, '', ('198.51.100.9', port))]  # noqa: E731
        import ipaddress
        local = {ipaddress.ip_address('203.0.113.5')}
        self.assertTrue(uptime.site_ready(monitor, local, here, http=mock.Mock(side_effect=AssertionError)))
        self.assertTrue(uptime.site_ready(monitor, local, elsewhere, http=mock.Mock(return_value={'status': 200})))
        from universalAddons.notify import netguard
        self.assertFalse(uptime.site_ready(monitor, local, elsewhere,
                                           http=mock.Mock(side_effect=netguard.GuardError('certificate'))))

    def test_site_down_mail_and_recovery_through_notify(self):
        self.active('mine.example.com')
        self.run_checks([False] * 6 + [True], lambda *a, **k: service.send(*a, **k), start=600)
        subjects = [m['Subject'] for _, m in self.mails]
        self.assertEqual(subjects, ['[IndiansCloud] mine.example.com: The website is DOWN',
                                    '[IndiansCloud] mine.example.com: The website is back UP'])


# ----------------------------------------------------------------------------- attack detection

def access_line(ts, ip='198.51.100.7', path='/', method='GET', status=200):
    stamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(ts))
    return '%s - - [%s] "%s %s HTTP/1.1" %d 512 "-" "Mozilla/5.0"' % (ip, stamp, method, path, status)


MODSEC = """--a1b2c3d4-A--
[14/Dec/2026:10:00:00 +0000] XYZ 198.51.100.7 51234 203.0.113.5 443
--a1b2c3d4-B--
POST /wp-login.php HTTP/1.1
Host: mine.example.com
--a1b2c3d4-F--
HTTP/1.1 403 Forbidden
--a1b2c3d4-H--
Message: Access denied with code 403 (phase 2).
--a1b2c3d4-Z--
--e5f6-A--
--e5f6-B--
GET / HTTP/1.1
Host: other.example.net
--e5f6-F--
HTTP/1.1 200 OK
--e5f6-Z--
""".splitlines()


class AttackDetection(Store):
    NOW = calendar.timegm((2026, 12, 14, 10, 5, 0))
    THRESHOLDS = dict(sites.DEFAULT_ATTACK)

    def test_parse_sample_log(self):
        lines = [access_line(self.NOW - 30 - i) for i in range(5)] + [
            access_line(self.NOW - 20, path='/wp-login.php', method='POST'),
            access_line(self.NOW - 3600), 'garbage line']
        stats = sitecheck.parse_access(lines, self.NOW)
        self.assertEqual((stats['requests'], stats['login']), (6, 1))
        self.assertEqual(stats['ips'], {'198.51.100.7'})
        offset = access_line(self.NOW - 30).replace('+0000', '+0530')   # same wall time, 5.5 hours earlier
        self.assertEqual(sitecheck.parse_access([offset], self.NOW - 19800)['requests'], 1)
        self.assertEqual(sitecheck.parse_access([offset], self.NOW)['requests'], 0)

    def test_rate_limit_spike_login_flood_modsec_and_bans(self):
        quiet = sitecheck.parse_access([access_line(self.NOW - 200 + i * 10) for i in range(20)], self.NOW)
        reasons, baseline = sitecheck.detect_attack(quiet, None, self.THRESHOLDS)
        self.assertEqual(reasons, [])
        for _ in range(sitecheck.BASELINE_SAMPLES):
            reasons, baseline = sitecheck.detect_attack(quiet, baseline, self.THRESHOLDS)
        self.assertEqual(baseline['samples'], 13)
        # 10x the normal ~5/min, above the 60/min floor but under the absolute 600/min limit.
        spike = sitecheck.parse_access([access_line(self.NOW - 50) for _ in range(80)], self.NOW)
        reasons, after = sitecheck.detect_attack(spike, baseline, self.THRESHOLDS)
        self.assertEqual(len(reasons), 1)
        self.assertIn('times the normal', reasons[0])
        self.assertEqual(after, baseline)   # an attack does not raise the normal rate
        flood = sitecheck.parse_access([access_line(self.NOW - 50) for _ in range(700)], self.NOW)
        self.assertIn('700 requests in one minute', sitecheck.detect_attack(flood, None, self.THRESHOLDS)[0][0])
        login = sitecheck.parse_access([access_line(self.NOW - 200 + i, path='/wp-login.php', method='POST')
                                        for i in range(150)], self.NOW)
        self.assertIn('login pages', ' '.join(sitecheck.detect_attack(login, None, self.THRESHOLDS)[0]))
        reasons = sitecheck.detect_attack(quiet, None, self.THRESHOLDS, modsec=51, bans=11)[0]
        self.assertEqual(len(reasons), 2)
        self.assertEqual(sitecheck.detect_attack(quiet, None, dict(self.THRESHOLDS, modsec=60), modsec=51)[0], [])

    def test_modsec_and_fail2ban_logs(self):
        self.assertEqual(sitecheck.parse_modsec(MODSEC), {'mine.example.com': 1})
        entry = json.dumps({'transaction': {'request': {'headers': {'Host': 'mine.example.com:443'}},
                                            'response': {'http_code': 403}}})
        self.assertEqual(sitecheck.parse_modsec([entry]), {'mine.example.com': 1})
        stamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.NOW - 60))
        old = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.NOW - 7200))
        lines = ['%s,123 fail2ban.actions [99]: NOTICE  [wordpress] Ban 198.51.100.7' % stamp,
                 '%s,123 fail2ban.actions [99]: NOTICE  [sshd] Ban 192.0.2.1' % old,
                 '%s,123 fail2ban.actions [99]: NOTICE  [sshd] Unban 192.0.2.2' % stamp]
        self.assertEqual(sitecheck.parse_bans(lines, self.NOW), {'198.51.100.7'})

    def test_access_log_is_read_incrementally_and_attack_mailed_once_an_hour(self):
        record = self.active()
        logs = os.path.join(self.dir, 'home', 'mine.example.com', 'logs')
        os.makedirs(logs)
        path = os.path.join(logs, 'mine.example.com.access_log')
        with open(path, 'w') as handle:
            handle.write(''.join(access_line(self.NOW - 3000) + '\n' for _ in range(900)))   # history
        row = {'master': 'mine.example.com', 'kind': 'website'}
        state, send = {}, mock.Mock(return_value={'sent': 1})
        root = os.path.join(self.dir, 'home')
        self.assertEqual(sitecheck.check_attack(record, row, state, self.NOW, send, {}, set(), root), 0)
        with open(path, 'a') as handle:
            handle.write(''.join(access_line(self.NOW - 40, ip='192.0.2.%d' % (i % 50)) + '\n' for i in range(650)))
        self.assertEqual(sitecheck.check_attack(record, row, state, self.NOW, send, {}, {'192.0.2.1'}, root), 1)
        args, kwargs = send.call_args
        self.assertEqual((args[1], kwargs['key'], kwargs['window']), ('attack', 'attack', 3600))
        self.assertIn('650 requests in one minute', args[3])
        # The same lines are not counted twice.
        send.reset_mock()
        self.assertEqual(sitecheck.check_attack(record, row, state, self.NOW + 300, send, {}, set(), root), 0)
        send.assert_not_called()
        # Through the real delivery: one e-mail, then the hourly de-duplication.
        for _ in range(2):
            sites.send_event('mine.example.com', 'attack', 'Possible attack', 'x', 'error', key='attack',
                             state='attack', window=3600, owner_id=7)
        self.assertEqual(len(self.mails), 1)


# ----------------------------------------------------------------------------- resources

class Resources(Store):
    LIMITS = {'cpu_cores': 2, 'memory_mb': 1024, 'processes': 100, 'disk_mb': 1000}

    def test_levels_against_the_package(self):
        usage = {'ticks': 10000 + 54000, 'rss_kb': 950 * 1024, 'tasks': 50, 'disk_kb': 500 * 1024}
        levels = sitecheck.resource_levels(usage, self.LIMITS, {'ticks': 10000, 'time': 0}, now=300)
        self.assertEqual(levels, {'cpu': 90, 'memory': 93, 'processes': 50, 'disk': 50})
        first = sitecheck.resource_levels(usage, self.LIMITS, None, now=300)
        self.assertNotIn('cpu', first)   # CPU needs two readings
        self.assertNotIn('disk', sitecheck.resource_levels(usage, dict(self.LIMITS, disk_mb=0), None, 300))

    def test_alerts_with_hysteresis(self):
        thresholds = dict(sites.DEFAULT_RESOURCES)
        self.assertEqual(sitecheck.resource_alerts({'memory': 93, 'cpu': 40}, thresholds, {}),
                         [('memory', 'high', 93, 90)])
        self.assertEqual(sitecheck.resource_alerts({'memory': 88}, thresholds, {'memory': 'high'}), [])
        self.assertEqual(sitecheck.resource_alerts({'memory': 85}, thresholds, {'memory': 'high'}),
                         [('memory', 'ok', 85, 90)])
        self.assertEqual(sitecheck.resource_alerts({'memory': 85}, thresholds, {}), [])
        self.assertEqual(sitecheck.resource_alerts({'disk': 96}, dict(thresholds, disk=97), {}), [])

    def test_check_resources_sends_high_then_recovery(self):
        record = self.active()
        row = {'user': 'mine1234', 'limits': self.LIMITS, 'disk_kb': 980 * 1024}
        send = mock.Mock(return_value={'sent': 1})
        state = {}
        with mock.patch.object(sitecheck, '_uid', return_value=1001):
            sitecheck.check_resources(record, row, {1001: {'ticks': 0, 'rss_kb': 100, 'tasks': 5}}, state, 0, send)
            self.assertEqual(send.call_args[0][1:3], ('resources', 'Disk quota at 98% of the limit'))
            self.assertEqual(send.call_args[1]['window'], 6 * 3600)
            send.reset_mock()
            row['disk_kb'] = 500 * 1024
            sitecheck.check_resources(record, row, {1001: {'ticks': 0, 'rss_kb': 100, 'tasks': 5}}, state, 300, send)
        self.assertEqual(send.call_args[1]['state'], 'ok')
        self.assertTrue(send.call_args[1]['recovery'])

    def test_settings_validation(self):
        self.active()
        record = sites.update_settings('mine.example.com', {'resources': {'cpu': 75}, 'attack': {'rpm': 1200},
                                                            'down_minutes': 10, 'events': {'changes': False}})
        self.assertEqual((record['resources']['cpu'], record['resources']['memory'], record['attack']['rpm'],
                          record['down_minutes'], record['events']['changes'], record['events']['down']),
                         (75, 90, 1200, 10, False, True))
        for spec in ({'resources': {'cpu': 40}}, {'attack': {'factor': 1}}, {'down_minutes': 0},
                     {'events': {'bogus': True}}, {'resources': {'swap': 90}}, {'email': 'nope'},
                     {'down_minutes': True}):
            with self.assertRaises(sites.SiteNotifyError, msg=spec):
                sites.update_settings('mine.example.com', spec)


# ----------------------------------------------------------------------------- monthly summary

class MonthlySummary(Store):
    def setUp(self):
        super().setUp()
        self.db = uptime.connect(':memory:')
        self.addCleanup(self.db.close)
        self.monitor_id = uptime.save_site_monitor(self.db, 7, 'mine.example.com', down_minutes=5, now=0)
        self.db.execute('UPDATE monitors SET wait_ready = 0 WHERE id = ?', (self.monitor_id,))
        self.start = time.mktime((2026, 11, 3, 12, 0, 0, 0, 0, -1))

    def check(self, ts, ok, ms=100):
        result = {'ok': ok, 'ms': ms if ok else None, 'error': '' if ok else 'timeout', 'cert_expires': None}
        uptime.apply_result(self.db, uptime.get(self.db, self.monitor_id), result, ts, mock.Mock())

    def test_month_stats_from_rollup_survive_pruning(self):
        for minute in range(100):
            self.check(self.start + 60 * minute, not 10 <= minute < 20, ms=100 + minute % 2 * 100)
        self.db.execute('DELETE FROM results')   # the 30-day raw history is gone by the 1st
        stats = uptime.month_stats(self.db, self.monitor_id, '2026-11', *sites.month_bounds(
            time.mktime((2026, 12, 1, 6, 0, 0, 0, 0, -1)))[1:])
        self.assertEqual((stats['checks'], stats['uptime'], stats['incidents'], stats['avg_ms']), (100, 90.0, 1, 150))
        self.assertEqual(stats['down_minutes'], 10)
        self.assertEqual(len(stats['incident_list']), 1)
        title, text = sites.monthly_text('mine.example.com', '2026-11', stats)
        self.assertEqual(title, 'Uptime summary for November 2026')
        self.assertIn('90.00%', text)
        self.assertIn('Incidents: 1 (down 10 minutes in total)', text)
        self.assertIn('Average response time: 150 ms', text)
        self.assertIn('was not checked', sites.monthly_text('mine.example.com', '2026-11', {'checks': 0})[1])

    def test_sent_on_the_first_once(self):
        record = self.active()
        sites.set_monitor(record['domain'], self.monitor_id)
        for minute in range(10):
            self.check(self.start + 60 * minute, True)
        later = time.mktime((2026, 12, 5, 9, 0, 0, 0, 0, -1))
        self.assertEqual(sites.send_monthly(self.db, later), [])
        first = time.mktime((2026, 12, 1, 0, 2, 0, 0, 0, -1))
        self.assertEqual(sites.send_monthly(self.db, first, lookup=lambda d: None), ['mine.example.com'])
        self.assertEqual(sites.send_monthly(self.db, first + 60, lookup=lambda d: None), [])
        self.assertEqual(self.mails[0][1]['Subject'], '[IndiansCloud] mine.example.com: Uptime summary for November 2026')
        self.assertIn('100.00%', self.text_of(self.mails[0][1]))
        self.assertEqual(sites.month_bounds(time.mktime((2027, 1, 1, 1, 0, 0, 0, 0, -1)))[0], '2026-12')


# ----------------------------------------------------------------------------- hooks

class Hooks(Store):
    def test_change_hooks_queue_only_for_subscribed_sites(self):
        self.assertFalse(sitehooks.php_changed('mine.example.com', 'PHP 8.3'))
        self.active()
        self.assertTrue(sitehooks.php_changed('mine.example.com', 'PHP 8.3'))
        self.assertTrue(sitehooks.status_changed('mine.example.com', 'Suspend'))
        self.assertEqual(self.mails, [])   # queued: nothing is sent on the request path
        sender = mock.Mock(return_value={'sent': 1})
        self.assertEqual(sites.flush(sender=sender, lookup=lambda d: {'owner_id': 7}), 2)
        first = sender.call_args_list[0]
        self.assertEqual(first[0][:3], (7, 'site_updates', 'mine.example.com: PHP version changed to PHP 8.3'))
        self.assertEqual((first[1]['site'], first[1]['site_event'], first[1]['site_title']),
                         ('mine.example.com', 'changes', 'PHP version changed to PHP 8.3'))
        sites.update_settings('mine.example.com', {'events': {'changes': False}})
        self.assertFalse(sitehooks.php_changed('mine.example.com', 'PHP 8.2'))

    def test_hooks_never_raise(self):
        self.active()
        with mock.patch.object(sites, 'queue', side_effect=RuntimeError('store broken')):
            self.assertFalse(sitehooks.php_changed('mine.example.com', 'PHP 8.3'))
            self.assertFalse(sitehooks.ssl_result('mine.example.com', [1, 'None', {'outcome': 'issued'}]))
            self.assertFalse(sitehooks.after_action('apps', 'control', {'domain': 'mine.example.com',
                                                                         'app_id': 'web', 'action': 'stop'}, {}))
        with mock.patch.object(sites, 'load', side_effect=OSError('denied')):
            self.assertFalse(sitehooks.ssl_result('mine.example.com', [0, 'boom']))
        self.assertFalse(sitehooks.creation_finished('not a domain'))
        self.assertFalse(sitehooks.subscribe_new_site('bad domain', 'x@example.org'))

    def test_add_on_actions_are_described(self):
        cases = [
            (('apps', 'control', {'domain': 'mine.example.com', 'app_id': 'api', 'action': 'restart'}, {}, None),
             'App api restarted'),
            (('apps', 'deploy_run', {'domain': 'mine.example.com', 'app_id': 'api'}, {'state': 'failed', 'error': 'npm'},
              None), 'App api deploy failed'),
            (('gitdeploy', 'deploy_run', {'domain': 'mine.example.com'},
              {'state': 'done', 'result': {'Deploy': {'commit': 'abcdef1234567890'}}}, None), 'Git deploy done'),
            (('laravel', 'install_run', {'domain': 'mine.example.com', 'path': 'app'}, {'state': 'done'}, None),
             'Laravel installed'),
            (('wordpress', 'install_run', {'domain': 'mine.example.com'}, {'state': 'done'}, None), 'WordPress installed'),
            (('laravel', 'point_public', {'domain': 'mine.example.com'},
              {'method': 'vhost', 'previous': '/home/x/public_html', 'detail': 'now public'}, None),
             'Document root changed'),
            (('apps', 'control', {'domain': 'mine.example.com', 'app_id': 'api', 'action': 'stop'}, None,
              RuntimeError('unit failed')), 'App api could not be stopped'),
        ]
        for args, title in cases:
            self.assertEqual(sitehooks.describe_action(*args)[1], title)
        self.assertIsNone(sitehooks.describe_action('gitdeploy', 'deploy_run', {'domain': 'mine.example.com'},
                                                    {'state': 'done', 'result': {'queued': True}}, None))
        self.assertIsNone(sitehooks.describe_action('laravel', 'point_public', {'domain': 'mine.example.com'},
                                                    {'method': 'htaccess'}, None))
        self.assertFalse(sitehooks.after_action('apps', 'list', {}, {}))

    def test_runner_keeps_the_action_result_when_notify_raises(self):
        from universalAddons import runner
        from universalAddons.privileged import encode_args
        fake = SimpleNamespace(ACTIONS={'control': lambda **kw: {'ok': kw}, 'bad': mock.Mock(side_effect=ValueError('x'))})
        with mock.patch.object(runner, 'MODULES', {'apps': 'fake'}), \
                mock.patch('importlib.import_module', return_value=fake), \
                mock.patch.object(sitehooks, 'after_action', side_effect=RuntimeError('notify down')) as hook:
            result = runner.run(['runner.py', 'apps', 'control', encode_args({'domain': 'a.example'})])
            self.assertEqual(result, {'ok': {'domain': 'a.example'}})
            with self.assertRaisesRegex(ValueError, 'x'):
                runner.run(['runner.py', 'apps', 'bad', encode_args({})])
        self.assertEqual(hook.call_count, 2)
        self.assertIsInstance(hook.call_args[0][4], ValueError)

    def test_panel_paths_keep_working_when_notify_raises(self):
        from websiteFunctions.test_wordpress_entitlements import load_wordpress_manager
        manager, ns, services = load_wordpress_manager()
        ns['php_binary_for_selection'] = lambda version: '/usr/local/lsws/lsphp83/bin/lsphp'
        ns['change_php_succeeded'] = lambda output: True
        services['ACLManager'].loadedACL.return_value = {'admin': 1}
        services['ACLManager'].checkOwnership.return_value = 1
        services['os'].path.isfile.return_value = True
        services['Websites'].objects.get.return_value.childdomains_set.filter.return_value = []
        services['virtualHostUtilities'].Server_root = '/usr/local/lsws'
        services['virtualHostUtilities'].cyberPanel = '/usr/local/CyberCP'
        with mock.patch.object(sitehooks, 'php_changed', side_effect=RuntimeError('notify down')) as hook:
            response = manager().changePHP(7, {'childDomain': 'mine.example.com', 'phpSelection': 'PHP 8.3'})
        self.assertEqual(json.loads(response.content)['changePHP'], 1)
        hook.assert_called_once_with('mine.example.com', 'PHP 8.3')
        from plogical import sslUtilities
        with mock.patch.object(sslUtilities, '_issueSSLForDomain', return_value=[1, 'None', {'outcome': 'issued'}]), \
                mock.patch.object(sitehooks, 'ssl_result', side_effect=RuntimeError('notify down')) as ssl_hook:
            self.assertEqual(sslUtilities.issueSSLForDomain('mine.example.com', 'a@example.org', '/home/x'),
                             [1, 'None', {'outcome': 'issued'}])
            sslUtilities.issueSSLForDomain('panel.example.net', 'a@example.org', '/x', isHostname=True)
        ssl_hook.assert_called_once()
        from plogical.virtualHostUtilities import virtualHostUtilities
        with mock.patch.object(sitehooks, 'creation_finished', side_effect=RuntimeError('notify down')):
            virtualHostUtilities.notifyCreationFinished('mine.example.com')

    def test_ssl_outcomes(self):
        self.assertEqual(sitehooks.ssl_outcome([1, 'None', {'outcome': 'issued'}]), 'issued')
        self.assertEqual(sitehooks.ssl_outcome([1, 'ok', {'outcome': 'renewed'}]), 'renewed')
        self.assertEqual(sitehooks.ssl_outcome([2, 'x', {'outcome': 'self_signed'}]), 'pending')
        self.assertEqual(sitehooks.ssl_outcome([2, 'x', {'outcome': 'existing_certificate'}]), 'failed')
        self.assertEqual(sitehooks.ssl_outcome([0, 'boom']), 'failed')
        self.assertEqual(sitehooks.ssl_outcome(None), 'failed')

    def test_owner_channels_get_a_copy_but_never_the_same_address_twice(self):
        self.active(email='owner@example.org')
        service.save_channel(7, {'type': 'email', 'address': 'Owner@example.org'})
        service.save_channel(7, {'type': 'email', 'address': 'team@example.org', 'name': 'Team'})
        delivered = []
        with mock.patch.object(service, 'send_email', side_effect=lambda address, message, runner=None: delivered.append(
                address)):
            result = sites.send_event('mine.example.com', 'changes', 'PHP version changed', 'x', owner_id=7)
        self.assertEqual(delivered, ['team@example.org'])
        self.assertEqual(result['sent'], 2)
        self.assertEqual([a for a, _ in self.mails], ['owner@example.org'])

    def test_rate_limit_per_site(self):
        self.active()
        for index in range(sites.RATE_PER_HOUR + 3):
            sites.deliver('mine.example.com', 'changes', 'Change %d' % index, 'x', key='c%d' % index, now=1000 + index)
        self.assertEqual(len(self.mails), sites.RATE_PER_HOUR)
        self.assertEqual(sites.public_view('mine.example.com')['log'][0]['result'], 'rate limited')


# ----------------------------------------------------------------------------- malware and the root check

class MalwareAndCheck(Store):
    FINDINGS = [{'severity': 'low', 'file': 'a.php', 'line': 1, 'reason': 'eval'},
                {'severity': 'high', 'file': 'wp-content/x.php', 'line': 12, 'reason': 'web shell'},
                {'severity': 'medium', 'file': 'b.php', 'line': None, 'reason': 'obfuscated'}]

    def test_malware_message_medium_or_worse(self):
        count, body = sitecheck.malware_message('mine.example.com', self.FINDINGS)
        self.assertEqual(count, 2)
        self.assertLess(body.index('[HIGH] wp-content/x.php:12'), body.index('[MEDIUM] b.php'))
        self.assertNotIn('a.php', body)
        self.assertEqual(sitecheck.malware_message('mine.example.com', self.FINDINGS[:1]), (0, ''))

    def test_site_check_end_to_end(self):
        self.active()
        logs = os.path.join(self.dir, 'home', 'mine.example.com', 'logs')
        os.makedirs(logs)
        open(os.path.join(logs, 'mine.example.com.access_log'), 'w').close()
        rows = {'mine.example.com': {'user': 'mine1234', 'master': 'mine.example.com', 'kind': 'website',
                                     'disk_kb': 990 * 1024, 'limits': {'cpu_cores': 1, 'memory_mb': 1024,
                                                                       'processes': 100, 'disk_mb': 1000}}}
        scans = mock.Mock(return_value=[(4, 'scan-4', self.FINDINGS)])
        send = mock.Mock(return_value={'sent': 1})
        with mock.patch.object(sitecheck, 'STATE_FILE', os.path.join(self.dir, 'global.json')), \
                mock.patch.object(sitecheck, '_uid', return_value=1001):
            result = sitecheck.site_check(1000, rows=rows, totals={}, send=send, modsec_lines=[], ban_lines=[],
                                          scans=scans, log_root=os.path.join(self.dir, 'home'))
            self.assertEqual((result['checked'], result['sent'], result['errors']), (1, 2, []))
            events = sorted(c[0][1] for c in send.call_args_list)
            self.assertEqual(events, ['malware', 'resources'])
            self.assertEqual(sites.load_state('mine.example.com')['checks']['malware_pk'], 4)
            scans.return_value = []
            sitecheck.site_check(1300, rows=rows, totals={}, send=send, modsec_lines=[], ban_lines=[], scans=scans,
                                 log_root=os.path.join(self.dir, 'home'))
            self.assertEqual(scans.call_args[0][1], 4)
        self.assertEqual(sitecheck.site_check(records=[]), {'checked': 0})


# ----------------------------------------------------------------------------- unsubscribe tokens

class Tokens(Store):
    def test_valid_invalid_and_expired(self):
        record = self.active()
        token = sites.make_token('mine.example.com', record['nonce'], now=1000)
        self.assertEqual(sites.check_token(token, now=2000)[0], 'mine.example.com')
        with self.assertRaises(sites.TokenExpired):
            sites.check_token(token, now=1000 + sites.TOKEN_DAYS * 86400 + 1)
        payload, signature = token.rsplit('.', 1)
        for bad in ('', 'x', token + 'a', payload + '.' + '0' * 64, payload[:-2] + 'AA.' + signature,
                    '<script>.%s' % signature):
            with self.assertRaises(sites.TokenError, msg=bad):
                sites.check_token(bad, now=2000)
        other = self.active('other.example.net')
        forged = sites.make_token('other.example.net', other['nonce'], now=1000).rsplit('.', 1)[0] + '.' + signature
        with self.assertRaises(sites.TokenError):
            sites.check_token(forged, now=2000)

    def test_changing_the_recipient_invalidates_old_links(self):
        record = self.active()
        token = sites.make_token('mine.example.com', record['nonce'])
        sites.update_settings('mine.example.com', {'email': 'new@example.org'})
        with self.assertRaises(sites.TokenError):
            sites.check_token(token)

    def test_public_page_confirms_then_unsubscribes_and_removes_the_monitor(self):
        record = self.active()
        with uptime.opened() as db:
            monitor_id = uptime.save_site_monitor(db, 7, 'mine.example.com')
        sites.set_monitor('mine.example.com', monitor_id)
        token = sites.make_token('mine.example.com', record['nonce'])
        factory = RequestFactory()
        page = siteviews.public_unsubscribe(factory.get('/addons/site-notifications/unsubscribe/', {'t': token}))
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Unsubscribe from mine.example.com?', page.content)
        self.assertEqual(sites.load('mine.example.com')['status'], 'active')   # a GET changes nothing
        done = siteviews.public_unsubscribe(factory.post('/addons/site-notifications/unsubscribe/', {'t': token}))
        self.assertIn(b'You are unsubscribed', done.content)
        self.assertEqual((sites.load('mine.example.com')['status'], sites.load('mine.example.com')['email']),
                         ('unsubscribed', ''))
        with uptime.opened() as db:
            self.assertIsNone(uptime.get(db, monitor_id))
        self.assertEqual(sites.deliver('mine.example.com', 'changes', 'x', 'y')['skipped'], 'not subscribed')
        again = siteviews.public_unsubscribe(factory.get('/x', {'t': token}))
        self.assertIn(b'You are unsubscribed', again.content)
        bad = siteviews.public_unsubscribe(factory.get('/x', {'t': 'nope'}))
        self.assertEqual(bad.status_code, 400)

    def test_one_click_post(self):
        record = self.active()
        token = sites.make_token('mine.example.com', record['nonce'])
        request = RequestFactory().post('/addons/site-notifications/unsubscribe/?t=%s' % token,
                                        {'List-Unsubscribe': 'One-Click'})
        response = siteviews.public_unsubscribe(request)
        self.assertEqual((response.status_code, response.content), (200, b'Unsubscribed.'))

    def test_middleware_lets_only_the_unsubscribe_path_through_without_a_session(self):
        source = open(os.path.join(os.path.dirname(service.__file__), '..', '..', 'CyberCP', 'secMiddleware.py')).read()
        self.assertIn("siteUnsubscribe = pathActual == '/addons/site-notifications/unsubscribe/'", source)
        from django.urls import resolve
        self.assertIs(resolve('/addons/site-notifications/unsubscribe/').func, siteviews.public_unsubscribe)


# ----------------------------------------------------------------------------- settings page

class SettingsPage(Store):
    def lookup(self, domain):
        return {'website_id': 11, 'child_id': None, 'owner_id': 7, 'kind': 'website', 'master': domain, 'ssl': True}

    def test_owner_turns_on_changes_tests_and_unsubscribes(self):
        with mock.patch.object(sites, 'site_lookup', side_effect=self.lookup):
            status, body, _ = helpers.post(siteviews.subscribe, {'site': 'mine.example.com', 'email': 'me@example.org'})
        self.assertEqual(status, 200, body)
        view = body['result']
        self.assertEqual((view['status'], view['email'], view['monitor']['waiting']), ('active', 'me@example.org', True))
        self.assertEqual(view['monitor']['target'], 'https://mine.example.com/')
        status, body, _ = helpers.post(siteviews.save, {'site': 'mine.example.com', 'settings': {'down_minutes': 15}})
        self.assertEqual(body['result']['down_minutes'], 15)
        with uptime.opened() as db:
            self.assertEqual(uptime.get(db, view['monitor']['id'])['down_minutes'], 15)
        self.assertEqual(helpers.post(siteviews.save, {'site': 'mine.example.com',
                                                       'settings': {'down_minutes': 0}})[0], 400)
        status, body, _ = helpers.post(siteviews.test, {'site': 'mine.example.com'})
        self.assertEqual((status, body['result']['email']), (200, 'me@example.org'))
        self.assertEqual(self.mails[0][1]['Subject'], '[IndiansCloud] mine.example.com: Test e-mail')
        self.assertEqual(helpers.post(siteviews.test, {'site': 'mine.example.com'})[0], 400)   # once a minute
        status, body, _ = helpers.post(siteviews.unsubscribe, {'site': 'mine.example.com'})
        self.assertEqual((status, body['result']['status']), (200, 'unsubscribed'))
        with uptime.opened() as db:
            self.assertIsNone(uptime.get(db, view['monitor']['id']))

    def test_ownership(self):
        self.active(helpers.FOREIGN)
        for view, body in ((siteviews.overview, {}), (siteviews.save, {'settings': {'down_minutes': 9}}),
                           (siteviews.test, {}), (siteviews.unsubscribe, {}),
                           (siteviews.subscribe, {'email': 'x@example.org'})):
            status, response, _ = helpers.post(view, dict(body, site=helpers.FOREIGN))
            self.assertEqual(status, 403, view.__name__)
        self.assertEqual(sites.load(helpers.FOREIGN)['down_minutes'], 5)
        status, body, _ = helpers.post(siteviews.overview, {'site': helpers.FOREIGN}, admin=True)
        self.assertEqual((status, body['result']['email']), (200, 'owner@example.org'))
        status, body, _ = helpers.post(siteviews.overview, {'site': 'blog.mine.example.com'})
        self.assertEqual((status, body['result']['status']), (200, 'off'))
        self.assertEqual(helpers.post(siteviews.overview, {'site': '../etc'})[0], 400)
        self.assertEqual(helpers.post(siteviews.overview, {'site': 'mine.example.com'},
                                      policy={'notify_for_users': False})[0], 403)

    def test_pages_render(self):
        from django.template.loader import render_to_string
        html = render_to_string('universalAddons/site_notifications.html', {'is_admin': False, 'site': 'mine.example.com',
                                                                            'panel_brand': 'IndiansCloud'})
        self.assertIn('data-site="mine.example.com"', html)
        self.assertIn('site-notifications.js', html)
        self.assertIn('IndiansCloud', html)
        status, values = helpers.page(siteviews.page)
        self.assertEqual((status, values['_template']), (200, 'universalAddons/site_notifications.html'))
        self.assertEqual(helpers.page(siteviews.page, policy={'notify_for_users': False})[0], 403)
        unsubscribe = render_to_string('universalAddons/site_unsubscribe.html', {'domain': 'a.example', 'token': 't'})
        self.assertIn('Unsubscribe from a.example?', unsubscribe)
        self.assertIn('IndiansCloud', unsubscribe)
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        website = open(os.path.join(root, 'websiteFunctions', 'templates', 'websiteFunctions', 'website.html'),
                       encoding='utf-8').read()
        self.assertIn('/addons/site-notifications/?site={{ domain|urlencode }}', website)

    def test_sweep_removes_subscriptions_of_deleted_or_recreated_sites(self):
        self.active('mine.example.com')
        sites.set_monitor('mine.example.com', 3)
        self.active('kept.example.com')
        remover = mock.Mock()
        info = {'mine.example.com': {'website_id': 99, 'kind': 'website'},   # re-created: another id
                'kept.example.com': {'website_id': 11, 'kind': 'website'}}
        self.assertEqual(sites.sweep(lambda d: info.get(d), remover), ['mine.example.com'])
        remover.assert_called_once_with(3, 'mine.example.com')
        self.assertIsNotNone(sites.load('kept.example.com'))
        self.assertEqual(sites.sweep(lambda d: None), ['kept.example.com'])

    def test_store_permissions(self):
        self.active()
        import stat
        path = sites.site_path('mine.example.com')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        self.assertFalse(sites.exists('../../etc/passwd'))
        with self.assertRaises(sites.SiteNotifyError):
            sites.site_path('../x')


class SendmailPathAndRetry(SimpleTestCase):
    """Cron runs with PATH=/usr/bin:/bin: sendmail must be called by absolute path, and an e-mail that
    could not be handed to the MTA must not be recorded as sent."""

    def test_sendmail_called_by_absolute_path(self):
        from universalAddons.notify import service as nsvc, sites as nsites
        self.assertTrue(nsvc.sendmail_path().startswith('/'))
        calls = []

        class R:
            returncode = 0
            stderr = b''
        nsites.sendmail('a@example.com', __import__('email.message', fromlist=['EmailMessage']).EmailMessage(),
                        runner=lambda argv, **kw: calls.append(argv) or R())
        self.assertTrue(calls[0][0].startswith('/'))

    def test_failed_delivery_is_not_marked_sent_and_can_retry(self):
        import inspect
        from universalAddons.notify import sites as nsites
        src = inspect.getsource(nsites.deliver)
        self.assertIn("data['keys'].pop(key, None)", src)
        self.assertTrue(hasattr(nsites, 'retry_reports'))
        self.assertFalse(nsites._report_delivered({'sent': 0, 'site': {'sent': 0}}))
        self.assertTrue(nsites._report_delivered({'sent': 1, 'site': {'sent': 1}}))


class SenderHostname(SimpleTestCase):

    def test_localhost_fqdn_is_skipped(self):
        from unittest import mock
        from universalAddons.notify import service as nsvc
        with mock.patch.object(nsvc.socket, 'gethostname', return_value='indianscloud.com'), \
                mock.patch.object(nsvc.socket, 'getfqdn', return_value='localhost'):
            self.assertEqual(nsvc.hostname(runner=lambda *a, **k: None), 'indianscloud.com')
        with mock.patch.object(nsvc.socket, 'gethostname', return_value='localhost'), \
                mock.patch.object(nsvc.socket, 'getfqdn', return_value='localhost.localdomain'):
            class R:
                stdout = b'mail.example.net\n'
            self.assertEqual(nsvc.hostname(runner=lambda *a, **k: R()), 'mail.example.net')


class EmailLogo(SimpleTestCase):

    def _record(self):
        return {'domain': 'example.com', 'email': 'owner@example.com', 'nonce': 'n' * 32}

    def test_logo_is_inline_and_referenced(self):
        from unittest import mock
        from universalAddons.notify import sites as nsites
        with mock.patch.object(nsites, 'panel_url', side_effect=lambda path: 'https://panel/' + path), \
                mock.patch.object(nsites, 'make_token', return_value='t'):
            mail = nsites.build_message(self._record(), 'Website created', 'Body', 'info')
        html_part = mail.get_body(preferencelist=('html',))
        images = [p for p in mail.walk() if p.get_content_type() == 'image/png']
        self.assertEqual(len(images), 1)
        cid = images[0]['Content-ID'].strip('<>')
        self.assertIn('cid:%s' % cid, html_part.get_content())
        self.assertTrue(images[0].get_content().startswith(b'\x89PNG'))

    def test_falls_back_to_text_header_without_logo(self):
        from unittest import mock
        from universalAddons.notify import sites as nsites
        with mock.patch.object(nsites, '_email_logo', return_value=b''), \
                mock.patch.object(nsites, 'panel_url', side_effect=lambda path: 'https://panel/' + path), \
                mock.patch.object(nsites, 'make_token', return_value='t'):
            mail = nsites.build_message(self._record(), 'Website created', 'Body', 'info')
        self.assertFalse([p for p in mail.walk() if p.get_content_type() == 'image/png'])
        self.assertIn('IndiansCloud &middot; example.com', mail.get_body(preferencelist=('html',)).get_content())
