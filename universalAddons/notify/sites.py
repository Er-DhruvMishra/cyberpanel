"""Per-website update e-mails: "Send updates about this website to this email".

A site subscription sends e-mail to the address chosen for one website (or child domain), in
addition to the owner's own notification channels, with a toggle per kind of event:

  report     creation report (what was created, SSL state, DKIM records, links)
  monthly    monthly uptime summary (sent on the 1st, from the uptime history)
  resources  CPU / memory / processes / disk quota near the package limit
  attack     request-rate spike, login floods, many ModSecurity blocks or fail2ban bans
  changes    PHP version, apps, SSL, suspension, document root, git deploys, installs
  malware    AI Scanner findings of medium severity or worse
  down       the home page fails for longer than the site's threshold (and the recovery)

Storage: the notification centre's private file store (NOTIFY_DIR, owned by the panel user,
directories 0700, files 0600), not a database table:
  sites/<domain>.json      the subscription: recipient, toggles, thresholds, the website/child id
                           it belongs to (so a deleted and re-created domain does not inherit it),
                           and the creation state while the website is still being created
  sitestate/<domain>.json  de-duplication keys, send times (rate limit), recent deliveries, and the
                           root-side checks' state (log offsets, request-rate baseline, CPU ticks)
  site-outbox/*.json       events queued by panel code paths (web requests and root workers) that
                           must not wait on the mail system; the minute cron delivers them
  site-secret.key          the HMAC key of the unsubscribe links
Files rather than a model because the writers run in three places - the web process, root
workers (website creation, SSL, add-on actions) and the panel user's minute cron - and the notify
store already handles exactly that (root hands files back to the panel user); a migration on the
live database is not needed, and a broken subscription file can never break website creation.
"""
import base64
import contextlib
import hashlib
import hmac
import html
import os
import re
import subprocess
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from universalAddons.notify import service

SITE_EVENTS = (
    ('report', 'Creation report: what was created, SSL, DKIM records and links'),
    ('monthly', 'Monthly uptime summary (on the 1st)'),
    ('down', 'Website down for longer than the threshold below, and when it is back up'),
    ('resources', 'High resource use: CPU, memory, processes or disk quota near the package limit'),
    ('attack', 'Possible attack: request spike, login flood, many firewall blocks or bans'),
    ('changes', 'Changes: PHP version, apps, SSL, suspension, document root, deploys, installs'),
    ('malware', 'Malware found by the AI Scanner (medium severity or worse)'),
)
SITE_EVENT_KEYS = tuple(key for key, _ in SITE_EVENTS)
# The owner's own channels get site events under these account-level subscriptions.
ACCOUNT_EVENT = {'report': 'site_updates', 'monthly': 'site_updates', 'changes': 'site_updates',
                 'resources': 'site_alerts', 'attack': 'site_alerts', 'malware': 'site_alerts', 'down': 'uptime'}

DEFAULT_DOWN_MINUTES = 5
DEFAULT_ATTACK = {'rpm': 600, 'factor': 10, 'login': 100, 'modsec': 50, 'bans': 10}
DEFAULT_RESOURCES = {'cpu': 90, 'memory': 90, 'processes': 90, 'disk': 90}
ATTACK_LIMITS = {'rpm': (30, 100000), 'factor': (2, 100), 'login': (10, 100000), 'modsec': (5, 100000),
                 'bans': (1, 10000)}
RESOURCE_LIMITS = (50, 100)
DOWN_LIMITS = (1, 1440)

RATE_PER_HOUR = 20            # e-mails per site per hour
TEST_INTERVAL = 60            # seconds between two test e-mails
TOKEN_DAYS = 90               # unsubscribe links stay valid this long
PENDING_MAX_AGE = 3 * 3600    # a creation not finished after this is given up
LOG_KEEP = 30
PANEL_PORT = int(os.environ.get('UA_PANEL_PORT', '8090'))
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
STATUS_PATH_RE = re.compile(r'^/home/cyberpanel/[0-9]{1,45}$')
TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{8,400}\.[0-9a-f]{64}$')


class SiteNotifyError(ValueError):
    pass


class TokenError(SiteNotifyError):
    pass


class TokenExpired(TokenError):
    pass


# ----------------------------------------------------------------------------- store

def clean_domain(domain):
    domain = str(domain or '').strip().lower().rstrip('.')
    if not DOMAIN_RE.match(domain):
        raise SiteNotifyError('Invalid domain.')
    return domain


def clean_email(address):
    address = str(address or '').strip()
    if len(address) > 254 or not service.EMAIL_RE.match(address) or '--' in address:
        raise SiteNotifyError('Enter a valid e-mail address.')
    return address


def site_path(domain):
    return os.path.join(service._dir('sites'), '%s.json' % clean_domain(domain))


def state_path(domain):
    return os.path.join(service._dir('sitestate'), '%s.json' % clean_domain(domain))


def exists(domain):
    """Cheap test (no directory creation) used by the hooks on every panel action."""
    try:
        return os.path.exists(os.path.join(service.NOTIFY_DIR, 'sites', '%s.json' % clean_domain(domain)))
    except (SiteNotifyError, OSError):
        return False


@contextlib.contextmanager
def locked(domain):
    import fcntl
    path = os.path.join(service._dir('sitestate'), '%s.lock' % clean_domain(domain))
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    service._hand_back(path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _int_in(value, low, high, default):
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else default


def normalize(data, domain):
    """A complete record from what is stored (unknown or invalid values fall back to defaults)."""
    data = dict(data or {})
    events = data.get('events') if isinstance(data.get('events'), dict) else {}
    attack = data.get('attack') if isinstance(data.get('attack'), dict) else {}
    resources = data.get('resources') if isinstance(data.get('resources'), dict) else {}
    pending = data.get('pending') if isinstance(data.get('pending'), dict) else {}
    return {
        'domain': domain,
        'email': data.get('email') if isinstance(data.get('email'), str) else '',
        'status': data.get('status') if data.get('status') in ('pending', 'active', 'unsubscribed') else 'active',
        'kind': data.get('kind') if data.get('kind') in ('website', 'child') else 'website',
        'master': data.get('master') if isinstance(data.get('master'), str) else domain,
        'website_id': data.get('website_id') if isinstance(data.get('website_id'), int) else None,
        'child_id': data.get('child_id') if isinstance(data.get('child_id'), int) else None,
        'owner_id': data.get('owner_id') if isinstance(data.get('owner_id'), int) else None,
        'created_by': data.get('created_by') if isinstance(data.get('created_by'), int) else None,
        'monitor_id': data.get('monitor_id') if isinstance(data.get('monitor_id'), int) else None,
        'nonce': data.get('nonce') if isinstance(data.get('nonce'), str) else '',
        'created': data.get('created') if isinstance(data.get('created'), (int, float)) else 0,
        'report_sent': data.get('report_sent') if isinstance(data.get('report_sent'), (int, float)) else 0,
        'pending': pending,
        'events': {key: events.get(key, True) is not False for key in SITE_EVENT_KEYS},
        'down_minutes': _int_in(data.get('down_minutes'), DOWN_LIMITS[0], DOWN_LIMITS[1], DEFAULT_DOWN_MINUTES),
        'attack': {key: _int_in(attack.get(key), *ATTACK_LIMITS[key], default) for key, default in DEFAULT_ATTACK.items()},
        'resources': {key: _int_in(resources.get(key), RESOURCE_LIMITS[0], RESOURCE_LIMITS[1], default)
                      for key, default in DEFAULT_RESOURCES.items()},
    }


def load(domain):
    """The subscription of `domain`, or None."""
    domain = clean_domain(domain)
    if not exists(domain):
        return None
    data = service._read(site_path(domain), None)
    return normalize(data, domain) if data is not None else None


def save(record):
    service._write_private(site_path(record['domain']), record)
    return record


def remove(domain):
    try:
        os.unlink(site_path(domain))
    except OSError:
        pass


def list_domains():
    try:
        names = os.listdir(os.path.join(service.NOTIFY_DIR, 'sites'))
    except OSError:
        return []
    found = []
    for name in sorted(names):
        if name.endswith('.json') and DOMAIN_RE.match(name[:-5]):
            found.append(name[:-5])
    return found


def active_records():
    records = []
    for domain in list_domains():
        record = load(domain)
        if record and record['status'] == 'active' and record['email']:
            records.append(record)
    return records


def load_state(domain):
    data = service._read(state_path(domain), {})
    for key, default in (('keys', {}), ('sent', []), ('log', []), ('checks', {})):
        if not isinstance(data.get(key), type(default)):
            data[key] = default
    if not isinstance(data.get('test'), (int, float)):
        data['test'] = 0
    return data


def save_state(domain, data):
    service._write_private(state_path(domain), data)


def subscribe(domain, email, owner_id=None, created_by=None, kind='website', master=None, pending=None,
              website_id=None, child_id=None, now=None):
    """Create or update the subscription of `domain` (status 'pending' while it is being created)."""
    domain = clean_domain(domain)
    email = clean_email(email)
    now = time.time() if now is None else now
    with locked(domain):
        current = load(domain)
        record = current or normalize({}, domain)
        if not current or record['email'].lower() != email.lower() or record['status'] == 'unsubscribed' \
                or not record['nonce']:
            record['nonce'] = os.urandom(8).hex()   # earlier unsubscribe links stop working
        record.update(email=email, kind=kind if kind in ('website', 'child') else 'website',
                      master=clean_domain(master) if master else domain, created=record['created'] or int(now))
        for key, value in (('owner_id', owner_id), ('created_by', created_by), ('website_id', website_id),
                           ('child_id', child_id)):
            if isinstance(value, int) and not isinstance(value, bool):
                record[key] = value
        if pending is not None:
            record['status'] = 'pending'
            record['pending'] = dict(pending, since=int(now))
            record['report_sent'] = 0
        else:
            record['status'] = 'active'
        save(record)
    return record


def update_pending(domain, **values):
    """Root side: note how the creation went (finished, SSL outcome) on a pending subscription."""
    domain = clean_domain(domain)
    if not exists(domain):
        return False
    with locked(domain):
        record = load(domain)
        if not record or record['status'] != 'pending':
            return False
        record['pending'].update(values)
        save(record)
    return True


def validate_settings(spec):
    """Clean settings from the browser: events, down_minutes, attack and resource thresholds."""
    if not isinstance(spec, dict):
        raise SiteNotifyError('Invalid settings.')
    clean = {}
    if 'events' in spec:
        events = spec['events']
        if not isinstance(events, dict) or any(k not in SITE_EVENT_KEYS or not isinstance(v, bool)
                                               for k, v in events.items()):
            raise SiteNotifyError('Invalid event selection.')
        clean['events'] = events
    if 'down_minutes' in spec:
        value = spec['down_minutes']
        if _int_in(value, DOWN_LIMITS[0], DOWN_LIMITS[1], None) is None:
            raise SiteNotifyError('The down threshold is %d to %d minutes.' % DOWN_LIMITS)
        clean['down_minutes'] = value
    if 'attack' in spec:
        attack = spec['attack']
        if not isinstance(attack, dict):
            raise SiteNotifyError('Invalid attack thresholds.')
        clean['attack'] = {}
        for key, value in attack.items():
            if key not in ATTACK_LIMITS or _int_in(value, *ATTACK_LIMITS[key], default=None) is None:
                raise SiteNotifyError('The %s threshold must be from %d to %d.' % ((key,) + ATTACK_LIMITS.get(key, (0, 0))))
            clean['attack'][key] = value
    if 'resources' in spec:
        resources = spec['resources']
        if not isinstance(resources, dict):
            raise SiteNotifyError('Invalid resource thresholds.')
        clean['resources'] = {}
        for key, value in resources.items():
            if key not in DEFAULT_RESOURCES or _int_in(value, RESOURCE_LIMITS[0], RESOURCE_LIMITS[1], None) is None:
                raise SiteNotifyError('Resource thresholds are percentages from %d to %d.' % RESOURCE_LIMITS)
            clean['resources'][key] = value
    if 'email' in spec:
        clean['email'] = clean_email(spec['email'])
    return clean


def update_settings(domain, spec):
    clean = validate_settings(spec)
    domain = clean_domain(domain)
    with locked(domain):
        record = load(domain)
        if not record or record['status'] == 'unsubscribed':
            raise SiteNotifyError('Update e-mails are off for this site. Turn them on first.')
        if 'email' in clean and clean['email'].lower() != record['email'].lower():
            record['nonce'] = os.urandom(8).hex()
        for key in ('events', 'attack', 'resources'):
            if key in clean:
                record[key].update(clean[key])
        for key in ('down_minutes', 'email'):
            if key in clean:
                record[key] = clean[key]
        save(record)
    return record


def unsubscribe(domain):
    """Stop the e-mails. Returns the record as it was (the caller removes the site monitor)."""
    domain = clean_domain(domain)
    with locked(domain):
        record = load(domain)
        if not record:
            return None
        before = dict(record)
        record.update(status='unsubscribed', email='', nonce='', pending={}, monitor_id=None)
        save(record)
    return before


def public_view(domain):
    record = load(domain)
    state = load_state(domain) if record else {'log': []}
    view = {'domain': clean_domain(domain), 'subscribed': bool(record and record['status'] != 'unsubscribed'),
            'events': [{'key': key, 'label': label, 'enabled': record['events'][key] if record else True}
                       for key, label in SITE_EVENTS],
            'log': list(reversed(state['log']))[:LOG_KEEP]}
    base = record or normalize({}, clean_domain(domain))
    view.update(status=base['status'] if record else 'off', email=base['email'],
                down_minutes=base['down_minutes'], attack=base['attack'], resources=base['resources'],
                monitor_id=base['monitor_id'])
    return view


# ----------------------------------------------------------------------------- unsubscribe tokens

def _secret():
    path = os.path.join(service._dir('state'), 'site-secret.key')
    try:
        with open(path) as handle:
            value = handle.read().strip()
        if len(value) >= 32:
            return value.encode('ascii')
    except OSError:
        pass
    value = os.urandom(32).hex()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as handle:
            handle.write(value)
        service._hand_back(path)
    except FileExistsError:
        with open(path) as handle:
            value = handle.read().strip()
    return value.encode('ascii')


def _b64(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def make_token(domain, nonce, now=None, days=TOKEN_DAYS):
    expires = int((time.time() if now is None else now) + days * 86400)
    payload = _b64(('%s|%s|%d' % (clean_domain(domain), nonce, expires)).encode('ascii'))
    return '%s.%s' % (payload, hmac.new(_secret(), payload.encode('ascii'), hashlib.sha256).hexdigest())


def check_token(token, now=None):
    """The domain an unsubscribe token is for. TokenError when forged or stale, TokenExpired when old."""
    token = str(token or '').strip()
    if not TOKEN_RE.match(token):
        raise TokenError('This unsubscribe link is not valid.')
    payload, signature = token.rsplit('.', 1)
    expected = hmac.new(_secret(), payload.encode('ascii'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise TokenError('This unsubscribe link is not valid.')
    try:
        domain, nonce, expires = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)).decode('ascii').split('|')
        expires = int(expires)
        domain = clean_domain(domain)
    except (ValueError, UnicodeDecodeError):
        raise TokenError('This unsubscribe link is not valid.')
    if (time.time() if now is None else now) > expires:
        raise TokenExpired('This unsubscribe link has expired. Sign in to IndiansCloud to change the e-mails of %s.'
                           % domain)
    record = load(domain)
    if not record or record['status'] == 'unsubscribed':
        return domain, None   # already off: nothing to do, not an error
    if not hmac.compare_digest(record['nonce'], nonce):
        raise TokenError('This unsubscribe link is no longer valid (the recipient changed since it was sent).')
    return domain, record


# ----------------------------------------------------------------------------- e-mail

def panel_url(path=''):
    return 'https://%s:%d/%s' % (service.hostname(), PANEL_PORT, path.lstrip('/'))


SECRET_PATTERNS = (
    (re.compile(r'(://)[^/\s:@]+:[^/\s@]+@'), r'\1***@'),
    (re.compile(r'(?i)\b(password|passwd|pass|token|secret|api[_-]?key)(\s*[=:]\s*)\S+'), r'\1\2***'),
    (re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abp]-[A-Za-z0-9-]{10,})\b'), '***'),
)


def redact(text):
    """Remove credentials that error messages from git, ACME or installers may carry."""
    text = str(text or '')
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _paragraphs_html(text):
    blocks = [b for b in re.split(r'\n\s*\n', text.strip()) if b.strip()]
    return ''.join('<p style="margin:0 0 12px">%s</p>' % '<br>'.join(html.escape(line) for line in block.split('\n'))
                   for block in blocks)


SEVERITY_COLOUR = {'info': '#2563eb', 'warning': '#d97706', 'error': '#dc2626', 'critical': '#b91c1c'}


def build_message(record, title, body, severity='info', body_html=None, now=None):
    """The e-mail (plain text plus simple HTML) for one site event."""
    domain = record['domain']
    host = service.hostname()
    manage = panel_url('addons/site-notifications/?site=%s' % domain)
    unsubscribe = panel_url('addons/site-notifications/unsubscribe/?t=%s' % make_token(domain, record['nonce'], now))
    subject = '[IndiansCloud] %s: %s' % (domain, str(title)[:180])
    body = redact(body)
    text = '%s\n\n%s\n\n--\nIndiansCloud on %s. You receive this because update e-mails are on for %s.\n' \
           'Change what you receive: %s\nUnsubscribe: %s\n' % (title, body.strip(), host, domain, manage, unsubscribe)
    colour = SEVERITY_COLOUR.get(severity, '#2563eb')
    logo = _email_logo()
    logo_cid = make_msgid(domain=host)[1:-1] if logo else ''
    if logo:
        header = ('<div style="padding-bottom:12px;margin-bottom:4px;border-bottom:1px solid #e5e7eb">'
                  '<img src="cid:%s" alt="IndiansCloud" width="200" height="45" style="display:block;border:0;'
                  'width:200px;height:auto"><div style="font-size:12px;color:#6b7280;margin-top:6px">%s</div></div>'
                  % (html.escape(logo_cid, quote=True), html.escape(domain)))
    else:
        header = '<div style="font-size:12px;color:#6b7280">IndiansCloud &middot; %s</div>' % html.escape(domain)
    page = (
        '<!doctype html><html><body style="margin:0;padding:16px;background:#f5f7fb;font-family:Arial,Helvetica,'
        'sans-serif;color:#1f2937;font-size:14px;line-height:1.5">'
        '<div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:8px;'
        'padding:20px">'
        '%s'
        '<h2 style="font-size:18px;margin:8px 0 16px;border-left:4px solid %s;padding-left:10px">%s</h2>%s'
        '<hr style="border:0;border-top:1px solid #e5e7eb;margin:20px 0 12px">'
        '<div style="font-size:12px;color:#6b7280">IndiansCloud on %s. You receive this because update e-mails are '
        'on for %s. <a href="%s">Change what you receive</a> &middot; <a href="%s">Unsubscribe</a></div>'
        '</div></body></html>') % (header, colour, html.escape(str(title)),
                                   redact(body_html) if body_html else _paragraphs_html(body),
                                   html.escape(host), html.escape(domain), html.escape(manage, quote=True),
                                   html.escape(unsubscribe, quote=True))
    mail = EmailMessage()
    mail['From'] = 'IndiansCloud <noreply@%s>' % host
    mail['To'] = record['email']
    mail['Subject'] = subject
    mail['Date'] = formatdate(now if now is not None else None, localtime=True)
    mail['Message-ID'] = make_msgid(domain='%s' % host)
    mail['List-Unsubscribe'] = '<%s>' % unsubscribe
    mail['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click'
    mail['Auto-Submitted'] = 'auto-generated'
    mail.set_content(text)
    mail.add_alternative(page, subtype='html')
    if logo:
        # Inline (cid:) so it shows without loading remote images; Gmail and Outlook do not show SVG.
        mail.get_payload()[1].add_related(logo, 'image', 'png', cid='<%s>' % logo_cid,
                                          filename='indianscloud-logo.png', disposition='inline')
    return mail


EMAIL_LOGO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          'static', 'universalAddons', 'brand', 'indianscloud-email-logo.png')


def _email_logo(path=None):
    try:
        with open(path or EMAIL_LOGO, 'rb') as handle:
            data = handle.read(512 * 1024)
        return data if data.startswith(b'\x89PNG') else b''
    except OSError:
        return b''


def sendmail(address, mail, runner=subprocess.run):
    """Hand the message to the local MTA, as the notification centre does."""
    sender = 'noreply@%s' % service.hostname()
    result = runner([service.sendmail_path(), '-i', '-f', sender, '--', address], input=mail.as_bytes(), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=60)
    if result.returncode != 0:
        raise SiteNotifyError('sendmail failed: %s' % (result.stderr or b'').decode('utf-8', 'replace')[-200:])


def _log(state, now, event, title, severity, result):
    state['log'] = (state['log'] + [{'time': int(now), 'event': event, 'title': str(title)[:200],
                                     'severity': severity, 'result': str(result)[:300]}])[-LOG_KEEP:]


def recipient(domain):
    try:
        record = load(domain)
    except SiteNotifyError:
        return ''
    return record['email'] if record and record['status'] == 'active' else ''


def deliver(domain, event, title, body, severity='info', key=None, state=None, recovery=False, window=None,
            now=None, html_body=None, mailer=None, force=False):
    """E-mail one event to the site's recipient, with de-duplication and a per-site rate limit.

    The same key and state go out at most once per `window` (at least 30 minutes); a changed state at
    once; recovery=True only after a different state was sent. Returns {'sent', 'skipped', 'errors'}.
    """
    domain = clean_domain(domain)
    record = load(domain)
    if not record or record['status'] != 'active' or not record['email']:
        return {'sent': 0, 'skipped': 'not subscribed', 'errors': []}
    if event not in SITE_EVENT_KEYS:
        raise SiteNotifyError('Unknown site event.')
    if not force and not record['events'].get(event, True):
        return {'sent': 0, 'skipped': 'event off', 'errors': []}
    if severity not in service.SEVERITIES:
        severity = 'info'
    now = time.time() if now is None else now
    key = str(key or '%s:%s' % (event, title))[:300]
    window = max(window or 0, service.DEDUP_SECONDS)
    with locked(domain):
        data = load_state(domain)
        previous = data['keys'].get(key)
        if recovery and (not previous or previous.get('state') == state):
            return {'sent': 0, 'skipped': 'no change', 'errors': []}
        if previous and previous.get('state') == state and now - previous.get('sent', 0) < window:
            return {'sent': 0, 'skipped': 'duplicate', 'errors': []}
        recent = [t for t in data['sent'] if isinstance(t, (int, float)) and now - t < 3600]
        if len(recent) >= RATE_PER_HOUR:
            _log(data, now, event, title, severity, 'rate limited')
            save_state(domain, data)
            return {'sent': 0, 'skipped': 'rate limit', 'errors': []}
        data['keys'][key] = {'state': state, 'sent': now}
        data['keys'] = {k: v for k, v in data['keys'].items()
                        if isinstance(v, dict) and now - v.get('sent', 0) < 35 * 86400}
        data['sent'] = recent + [now]
        save_state(domain, data)
    errors = []
    try:
        (mailer or sendmail)(record['email'], build_message(record, title, body, severity, html_body, now))
        sent = 1
    except Exception as exc:
        sent, errors = 0, [str(exc)[:200]]
    with locked(domain):
        data = load_state(domain)
        if not sent:
            # Not delivered: forget the de-duplication entry and the rate-limit slot, so a retry
            # (or the next check) can send it instead of treating it as a duplicate.
            if previous is None:
                data['keys'].pop(key, None)
            else:
                data['keys'][key] = previous
            data['sent'] = [t for t in data['sent'] if t != now]
        _log(data, now, event, title, severity, 'e-mailed' if sent else 'failed: %s' % '; '.join(errors))
        save_state(domain, data)
    return {'sent': sent, 'skipped': '', 'errors': errors}


def mark_sent(domain, key, state, now=None):
    """Record that `key` is in `state` without sending (e.g. "SSL pending" told by the creation report)."""
    with locked(domain):
        data = load_state(domain)
        data['keys'][str(key)[:300]] = {'state': state, 'sent': time.time() if now is None else now}
        save_state(domain, data)


def send_test(domain, now=None, mailer=None):
    domain = clean_domain(domain)
    record = load(domain)
    if not record or record['status'] != 'active':
        raise SiteNotifyError('Update e-mails are not on for this site yet.')
    now = time.time() if now is None else now
    with locked(domain):
        data = load_state(domain)
        if now - data['test'] < TEST_INTERVAL:
            raise SiteNotifyError('Wait a minute before sending another test e-mail.')
        data['test'] = now
        save_state(domain, data)
    try:
        (mailer or sendmail)(record['email'], build_message(
            record, 'Test e-mail', 'This is a test of the update e-mails for %s. If you can read it, they reach %s.'
            % (domain, record['email']), 'info', None, now))
    except Exception as exc:
        raise SiteNotifyError('The test e-mail failed: %s' % str(exc)[:300])
    return {'sent': True, 'email': record['email']}


# ----------------------------------------------------------------------------- outbox

def wants(domain, event):
    """Would the site take this event now? (cheap: one small file read; used before queueing)."""
    if not exists(domain):
        return False
    record = load(domain)
    return bool(record and record['status'] == 'active' and record['email'] and record['events'].get(event, True))


def queue(domain, event, title, body, severity='info', key=None, state=None, recovery=False, window=None):
    """Queue a site event for the minute cron (request paths and root workers never wait on mail)."""
    domain = clean_domain(domain)
    if event not in SITE_EVENT_KEYS:
        raise SiteNotifyError('Unknown site event.')
    if not wants(domain, event):
        return False
    entry = {'domain': domain, 'event': event, 'title': str(title)[:200], 'body': redact(body)[:6000],
             'severity': severity, 'key': key, 'state': state, 'recovery': bool(recovery), 'window': window,
             'queued': int(time.time())}
    service._write_private(os.path.join(service._dir('site-outbox'), '%020d-%s.json'
                                        % (time.time_ns(), os.urandom(4).hex())), entry)
    return True


def site_lookup(domain):
    """{website_id, child_id, owner_id, kind, master} of a website or child domain, or None."""
    from universalAddons import django_env
    django_env.setup()
    from websiteFunctions.models import ChildDomains, Websites
    site = Websites.objects.filter(domain=domain).first()
    if site is not None:
        return {'website_id': site.pk, 'child_id': None, 'owner_id': site.admin_id, 'kind': 'website',
                'master': site.domain, 'ssl': site.ssl == 1}
    child = ChildDomains.objects.select_related('master').filter(domain=domain).first()
    if child is not None:
        return {'website_id': child.master_id, 'child_id': child.pk, 'owner_id': child.master.admin_id,
                'kind': 'child', 'master': child.master.domain, 'ssl': child.ssl == 1}
    return None


def owner_of(domain, record, lookup=site_lookup):
    try:
        info = lookup(domain)
    except Exception:
        info = None
    if info and info.get('owner_id'):
        return info['owner_id']
    return record.get('owner_id') if record else None


def event_key(domain, key):
    """The de-duplication key a site event is stored under (in the site's and the owner's state)."""
    return 'site:%s:%s' % (domain, key)


def send_event(domain, event, title, body, severity='info', key=None, state=None, recovery=False, window=None,
               now=None, html_body=None, owner_id=None, sender=None, lookup=site_lookup):
    """Deliver a site event to the site recipient and to the owner's own channels."""
    record = load(domain)
    if not record:
        return {'sent': 0, 'skipped': 'not subscribed', 'errors': []}
    owner = owner_id or owner_of(domain, record, lookup)
    sender = sender or service.send
    return sender(owner, ACCOUNT_EVENT[event], '%s: %s' % (domain, title), body, severity,
                  key=event_key(domain, key or event), state=state, recovery=recovery,
                  window=window or service.DEDUP_SECONDS, now=now, site=domain, site_event=event, site_title=title,
                  site_html=html_body)


def switch_https(domain):
    """The site's certificate was issued: its uptime monitor checks https:// from now on."""
    from universalAddons.uptime import service as uptime
    with uptime.opened() as db:
        uptime.use_https(db, clean_domain(domain))


def flush(limit=200, sender=None, lookup=site_lookup, https_switcher=None):
    directory = service._dir('site-outbox')
    done = 0
    for name in sorted(os.listdir(directory))[:limit]:
        if not name.endswith('.json'):
            continue
        path = os.path.join(directory, name)
        entry = service._read(path, None)
        try:
            os.unlink(path)
        except OSError:
            continue
        if entry and entry.get('https'):
            try:
                (https_switcher or switch_https)(entry['https'])
            except Exception:
                pass
            continue
        if not entry or time.time() - entry.get('queued', 0) > 86400 or entry.get('event') not in SITE_EVENT_KEYS:
            continue
        try:
            send_event(entry['domain'], entry['event'], entry['title'], entry['body'], entry.get('severity', 'info'),
                       key=entry.get('key'), state=entry.get('state'), recovery=entry.get('recovery', False),
                       window=entry.get('window'), sender=sender, lookup=lookup)
            done += 1
        except Exception:
            pass
    return done


# ----------------------------------------------------------------------------- creation report

SSL_TEXT = {
    'issued': "Issued: a Let's Encrypt certificate is installed and the site answers on https://.",
    'pending': "Pending: the domain does not point to this server yet, so a temporary self-signed certificate is "
               "installed. IndiansCloud retries every day and issues the Let's Encrypt certificate within 24 hours "
               "after the domain's DNS points to this server (you can also issue it at once from the website's "
               "page). You will get an e-mail when it is issued.",
    'failed': "Not issued: the certificate request failed. Check the domain's DNS, then issue SSL from the website's page.",
    'off': 'Not requested when the website was created. You can issue a free certificate from the website\'s page.',
    'unknown': 'Requested; open the website\'s page in IndiansCloud to see its state.',
}


def collect_creation_info(domain, record):
    """Facts for the creation report, from the panel database. Never passwords or keys."""
    from universalAddons import django_env
    django_env.setup()
    from websiteFunctions.models import ChildDomains, Websites
    info = {'domain': domain, 'kind': record['kind'], 'ssl': record['pending'].get('ssl') or
            ('unknown' if record['pending'].get('ssl_requested', True) else 'off')}
    site = Websites.objects.select_related('package', 'admin').filter(domain=domain).first()
    if site is not None:
        info.update(owner=site.admin.userName, package=site.package.packageName, php=site.phpSelection,
                    docroot='/home/%s/public_html' % domain, master=domain)
    else:
        child = ChildDomains.objects.select_related('master__package', 'master__admin').get(domain=domain)
        info.update(owner=child.master.admin.userName, package=child.master.package.packageName,
                    php=child.phpSelection, docroot=child.path, master=child.master.domain)
    try:
        from dns.models import Domains, Records
        zone = Domains.objects.filter(name=domain).first() or Domains.objects.filter(name=info['master']).first()
        if zone is not None:
            info['nameservers'] = sorted({r.content.rstrip('.') for r in Records.objects.filter(
                domain_id=zone.id, type='NS') if r.content})
            info['dkim'] = [r.content for r in Records.objects.filter(
                domain_id=zone.id, type='TXT', name='default._domainkey.%s' % domain) if r.content][:1]
            info['mail_domain'] = Records.objects.filter(domain_id=zone.id, name='mail.%s' % domain).exists()
    except Exception:
        pass
    try:
        from freeSubdomains.models import FreeSubdomain
        info['free_subdomain'] = FreeSubdomain.objects.filter(site=domain).values_list('fqdn', flat=True).first() or ''
    except Exception:
        info['free_subdomain'] = ''
    try:
        from plogical.acl import ACLManager
        info['ip'] = ACLManager.GetServerIP().strip()
    except Exception:
        info['ip'] = ''
    return info


def creation_report(info):
    """(title, text, html) of the creation report."""
    domain = info['domain']
    ssl = info.get('ssl') if info.get('ssl') in SSL_TEXT else 'unknown'
    rows = [
        ('Domain', domain),
        ('Type', 'Child domain of %s' % info['master'] if info.get('kind') == 'child' else 'Website'),
        ('Owner', info.get('owner', '')),
        ('Package', info.get('package', '')),
        ('PHP version', info.get('php', '')),
        ('Document root', info.get('docroot', '')),
        ('SSL', SSL_TEXT[ssl]),
    ]
    if info.get('free_subdomain'):
        rows.append(('Free subdomain', '%s (its DNS is managed by IndiansCloud; nothing to set up)'
                     % info['free_subdomain']))
    if info.get('mail_domain'):
        rows.append(('Mail domain', 'mail.%s' % domain))
    if info.get('nameservers'):
        rows.append(('Nameservers', ', '.join(info['nameservers'])))
    if info.get('ip'):
        rows.append(('Server IP address', info['ip']))
    links = [('Control panel', panel_url()), ('Manage this website', panel_url('websites/%s' % info['master'])),
             ('Webmail', panel_url('webmail/'))]
    dns_lines = []
    if info.get('ip') and not info.get('free_subdomain'):
        dns_lines.append('A     %s  ->  %s' % (domain, info['ip']))
        dns_lines.append('A     www.%s  ->  %s' % (domain, info['ip']))
    if info.get('dkim'):
        dns_lines.append('TXT   default._domainkey.%s  ->  %s' % (domain, info['dkim'][0]))
    title = 'Website created' if info.get('kind') != 'child' else 'Domain created'
    text = ['%s is ready on IndiansCloud.' % domain, '']
    text += ['%s: %s' % (label, value) for label, value in rows if value]
    if dns_lines:
        text += ['', 'If the DNS of %s is not hosted on this server (its nameservers are elsewhere), add these records '
                     'at your DNS provider:' % domain] + ['  ' + line for line in dns_lines]
    text += [''] + ['%s: %s' % pair for pair in links]
    cell = 'padding:6px 10px;border-bottom:1px solid #eef0f4;vertical-align:top'
    page = '<p style="margin:0 0 12px">%s is ready on IndiansCloud.</p>' % html.escape(domain)
    page += '<table style="border-collapse:collapse;width:100%">' + ''.join(
        '<tr><td style="%s;color:#6b7280;white-space:nowrap">%s</td><td style="%s">%s</td></tr>'
        % (cell, html.escape(label), cell, html.escape(str(value))) for label, value in rows if value) + '</table>'
    if dns_lines:
        page += ('<p style="margin:16px 0 6px">If the DNS of %s is not hosted on this server, add these records at '
                 'your DNS provider:</p><pre style="background:#f3f4f6;padding:10px;border-radius:6px;white-space:'
                 'pre-wrap;word-break:break-all;font-size:12px">%s</pre>'
                 % (html.escape(domain), html.escape('\n'.join(dns_lines))))
    page += '<p style="margin:16px 0 0">%s</p>' % ' &middot; '.join(
        '<a href="%s">%s</a>' % (html.escape(url, quote=True), html.escape(label)) for label, url in links)
    return title, '\n'.join(text), page


def _status_text(path):
    """The last bytes of the creation status file the worker writes ('' when unreadable)."""
    if not isinstance(path, str) or not STATUS_PATH_RE.match(path):
        return ''
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as handle:
            return handle.read()[-500:].decode('utf-8', 'replace')
    except OSError:
        return ''


def activate(domain, info, now=None):
    with locked(domain):
        record = load(domain)
        if not record or record['status'] != 'pending':
            return None
        record.update(status='active', website_id=info.get('website_id'), child_id=info.get('child_id'),
                      owner_id=info.get('owner_id') or record['owner_id'], kind=info.get('kind', record['kind']),
                      master=info.get('master') or record['master'])
        save(record)
    return record


def set_monitor(domain, monitor_id):
    with locked(domain):
        record = load(domain)
        if record:
            record['monitor_id'] = monitor_id
            save(record)


REPORT_RETRY_SECONDS = 24 * 3600


def _report_delivered(result):
    site = (result or {}).get('site', result) or {}
    return bool(site.get('sent'))


def _send_report(domain, record, info, now, info_reader=None, sender=None, lookup=None):
    """Send the creation report; record it as sent only when the site e-mail was delivered."""
    title, text, page = creation_report((info_reader or collect_creation_info)(domain, record))
    result = send_event(domain, 'report', title, text, 'info', key='report', state='sent', now=now, html_body=page,
                        owner_id=info.get('owner_id'), sender=sender, lookup=lookup or site_lookup)
    if not _report_delivered(result):
        return False
    with locked(domain):
        current = load(domain)
        if current:
            current['report_sent'] = int(now)
            save(current)
    return True


def retry_reports(now=None, lookup=site_lookup, info_reader=collect_creation_info, sender=None):
    """Minute cron: creation reports that could not be e-mailed (e.g. the MTA was unavailable) are
    retried for a day after the website was created."""
    now = time.time() if now is None else now
    sent = []
    for domain in list_domains():
        record = load(domain)
        if not record or record['status'] != 'active' or record.get('report_sent') or not record.get('email'):
            continue
        if not record['events'].get('report', True) or now - record.get('created', now) > REPORT_RETRY_SECONDS:
            continue
        info = lookup(domain)
        if info is None:
            continue
        try:
            if _send_report(domain, record, info, now, info_reader, sender, lookup):
                sent.append(domain)
        except Exception:
            pass
    return sent


def process_pending(now=None, lookup=site_lookup, info_reader=collect_creation_info, sender=None,
                    monitor_maker=None):
    """Minute cron: subscriptions of websites being created. When the creation finished, link the
    subscription to the website, add its uptime monitor and send the creation report."""
    now = time.time() if now is None else now
    done = []
    for domain in list_domains():
        record = load(domain)
        if not record or record['status'] != 'pending':
            continue
        pending = record['pending']
        age = now - pending.get('since', now)
        status = _status_text(pending.get('status_path'))
        finished = bool(pending.get('finished')) or '[200]' in status
        failed = '[404]' in status and not finished
        if not (finished or failed or age > PENDING_MAX_AGE):
            continue
        info = lookup(domain)
        if info is None:
            if failed or age > PENDING_MAX_AGE or age > 900:
                remove(domain)   # the creation failed: nothing to report
            continue
        record = activate(domain, info, now)
        if record is None:
            continue
        if monitor_maker is not None:
            try:
                monitor_id = monitor_maker(record, info)
                if monitor_id:
                    set_monitor(domain, monitor_id)
            except Exception:
                pass
        try:
            if not _send_report(domain, record, info, now, info_reader, sender, lookup):
                done.append(domain)
                continue
            if record['pending'].get('ssl') == 'pending':
                # The daily retries stay quiet (7 days) until the outcome changes.
                mark_sent(domain, event_key(domain, 'ssl'), 'pending')
        except Exception:
            pass
        done.append(domain)
    return done


def sweep(lookup=site_lookup, monitor_remover=None):
    """Hourly: drop subscriptions whose website was deleted (or deleted and created again by someone)."""
    removed = []
    for domain in list_domains():
        record = load(domain)
        if not record or record['status'] == 'pending':
            continue
        try:
            info = lookup(domain)
        except Exception:
            continue
        stale = info is None or (record['kind'] == 'website' and record['website_id'] not in (None, info['website_id'])) \
            or (record['kind'] == 'child' and record['child_id'] not in (None, info.get('child_id')))
        if not stale:
            continue
        if record['monitor_id'] and monitor_remover is not None:
            try:
                monitor_remover(record['monitor_id'], domain)
            except Exception:
                pass
        remove(domain)
        removed.append(domain)
    return removed


# ----------------------------------------------------------------------------- monthly summary

def month_bounds(now):
    """(label, start, end) of the calendar month before `now` (local time)."""
    current = time.localtime(now)
    year, month = (current.tm_year, current.tm_mon - 1) if current.tm_mon > 1 else (current.tm_year - 1, 12)
    start = time.mktime((year, month, 1, 0, 0, 0, 0, 0, -1))
    end = time.mktime((current.tm_year, current.tm_mon, 1, 0, 0, 0, 0, 0, -1))
    return time.strftime('%Y-%m', time.localtime(start)), int(start), int(end)


def monthly_text(domain, label, stats):
    """(title, text) of the monthly uptime summary; stats from uptime.service.month_stats."""
    month = time.strftime('%B %Y', time.strptime(label, '%Y-%m'))
    title = 'Uptime summary for %s' % month
    if not stats or not stats.get('checks'):
        return title, ('%s was not checked in %s (the monitor waits until the domain points to this server or its '
                       'certificate is issued).' % (domain, month))
    lines = ['Uptime of %s in %s: %.2f%%' % (domain, month, stats['uptime']),
             'Incidents: %d (down %d minutes in total)' % (stats['incidents'], stats['down_minutes']),
             'Average response time: %s' % ('%d ms' % stats['avg_ms'] if stats.get('avg_ms') is not None else 'n/a'),
             'Checks: %d' % stats['checks']]
    for incident in stats.get('incident_list', [])[:10]:
        lines.append('  - %s, %d min: %s' % (time.strftime('%d %b %H:%M', time.localtime(incident['started'])),
                                             incident['minutes'], incident['reason'] or 'not answering'))
    return title, '\n'.join(lines)


def send_monthly(db, now=None, stats_for=None, sender=None, lookup=site_lookup):
    """On the 1st (to the 3rd, if the server was off): last month's summary for every subscribed site.
    Runs from the minute cron; the uptime database remembers which month was sent."""
    now = time.time() if now is None else now
    if time.localtime(now).tm_mday > 3:
        return []
    label, start, end = month_bounds(now)
    row = db.execute("SELECT value FROM meta WHERE key = 'site_monthly'").fetchone()
    if row and row[0] == label:
        return []
    db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('site_monthly', ?)", (label,))
    db.commit()
    if stats_for is None:
        from universalAddons.uptime import service as uptime
        stats_for = lambda monitor_id: uptime.month_stats(db, monitor_id, label, start, end)   # noqa: E731
    sent = []
    for record in active_records():
        if not record['events'].get('monthly') or not record['monitor_id']:
            continue
        try:
            title, text = monthly_text(record['domain'], label, stats_for(record['monitor_id']))
            send_event(record['domain'], 'monthly', title, text, 'info', key='monthly:%s' % label, state='sent',
                       now=now, sender=sender, lookup=lookup)
            sent.append(record['domain'])
        except Exception:
            pass
    return sent
