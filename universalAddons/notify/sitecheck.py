"""Root-side checks for websites with update e-mails on (runner.py notify site_check, every 5 minutes).

Root is needed for the per-site access logs, the ModSecurity audit log, the fail2ban log and /proc
of other users (hidepid=2). Only sites with an active subscription are looked at; with none, the
check returns before touching the panel database.

Resources (event 'resources'), against the website's package, as a percentage:
  cpu        CPU time used by the site's Linux user over the last interval / package cpuCores
  memory     resident memory of the user's processes / package memoryLimitMB
  processes  tasks of the user / process hard limit (Resource Limits value when set, else the package)
  disk       disk usage from the Resource Limits disk scan / package diskSpace
  An alert when a value reaches its threshold (default 90%), again at most every 6 hours while it
  stays high, and a "back to normal" message once it is 5 points below.

Attack (event 'attack'), over the new lines of the site's access log since the last run:
  rpm     more than N requests in one minute (default 600)
  factor  a minute with at least `factor` times the site's normal rate (default 10x; the normal rate
          is a moving average of quiet intervals, used after an hour of history, and the spike must
          be at least 60 requests/minute)
  login   more than N requests to login endpoints (wp-login.php, xmlrpc.php...) in the interval (100)
  modsec  more than N ModSecurity blocks for the site's host name in the interval (50)
  bans    more than N addresses banned by fail2ban that sent requests to the site in the interval (10)
  At most one attack e-mail per site per hour.

Malware (event 'malware'): AI Scanner scans of the site completed since the subscription started,
with findings of medium severity or worse; one e-mail per scan.
"""
import calendar
import json
import os
import re
import time

from universalAddons.notify import service, sites

STATE_FILE = os.environ.get('UA_SITE_CHECK_STATE', '/var/lib/cyberpanel-universal/site-check.json')
MODSEC_LOG = '/usr/local/lsws/logs/auditmodsec.log'
FAIL2BAN_LOG = '/var/log/fail2ban.log'
MAX_READ = 20 * 1024 * 1024
WINDOW = 600                  # only log lines of the last 10 minutes count
RESOURCE_WINDOW = 6 * 3600
ATTACK_WINDOW = 3600
HYSTERESIS = 5
BASELINE_SAMPLES = 12
SPIKE_FLOOR = 60
LOGIN_PATHS = ('/wp-login.php', '/xmlrpc.php', '/administrator/index.php', '/user/login', '/admin/login')
SEVERITY_RANK = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
MONTHS = {name: index for index, name in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep',
                                                    'Oct', 'Nov', 'Dec'), 1)}
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] '
                       r'"(\S+) (\S+)[^"]*" (\d{3})')
BAN_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*\bBan ([0-9A-Fa-f:.]+)\s*$')


# ----------------------------------------------------------------------------- logs

def read_new(path, position, max_read=MAX_READ):
    """(lines, new position) of what was appended to `path` since `position` ({'inode', 'offset'}).
    The first look only records the end; a rotated or truncated file is read from its start."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return [], position or {}
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not position or not isinstance(position.get('offset'), int):
            return [], {'inode': info.st_ino, 'offset': info.st_size}
        offset = position['offset'] if position.get('inode') == info.st_ino and info.st_size >= position['offset'] else 0
        offset = max(offset, info.st_size - max_read)
        handle.seek(offset)
        data = handle.read(info.st_size - offset)
    text = data.decode('utf-8', 'replace')
    if not text.endswith('\n') and '\n' in text:   # keep a partly written last line for next time
        cut = text.rindex('\n') + 1
        consumed = len(text[:cut].encode('utf-8', 'replace'))
        text = text[:cut]
    else:
        consumed = len(data)
    return text.splitlines(), {'inode': info.st_ino, 'offset': offset + consumed}


def parse_access(lines, now, window=WINDOW):
    """Requests of the last `window` seconds: per minute counts, login attempts and client addresses."""
    stats = {'requests': 0, 'per_minute': {}, 'login': 0, 'ips': set(), 'first': None, 'last': None}
    for line in lines:
        match = ACCESS_RE.match(line)
        if not match:
            continue
        ip, day, mon, year, hour, minute, second, sign, tzh, tzm, method, path, status = match.groups()
        if mon not in MONTHS:
            continue
        offset = (int(tzh) * 3600 + int(tzm) * 60) * (1 if sign == '+' else -1)
        ts = calendar.timegm((int(year), MONTHS[mon], int(day), int(hour), int(minute), int(second))) - offset
        if ts < now - window:
            continue
        stats['requests'] += 1
        bucket = ts - ts % 60
        stats['per_minute'][bucket] = stats['per_minute'].get(bucket, 0) + 1
        stats['ips'].add(ip)
        stats['first'] = ts if stats['first'] is None else min(stats['first'], ts)
        stats['last'] = ts if stats['last'] is None else max(stats['last'], ts)
        if path.split('?', 1)[0].lower() in LOGIN_PATHS and method in ('POST', 'GET'):
            stats['login'] += 1
    return stats


def detect_attack(stats, baseline, thresholds, modsec=0, bans=0):
    """(reasons, new baseline). baseline: {'rpm': moving average of requests/minute, 'samples': n}."""
    baseline = dict(baseline or {})
    peak = max(stats['per_minute'].values()) if stats['per_minute'] else 0
    span = max(1, len(stats['per_minute']))
    average = stats['requests'] / float(span)
    reasons = []
    if peak > thresholds['rpm']:
        reasons.append('%d requests in one minute (alert above %d)' % (peak, thresholds['rpm']))
    normal = baseline.get('rpm') or 0
    if baseline.get('samples', 0) >= BASELINE_SAMPLES and normal > 0 and peak >= SPIKE_FLOOR \
            and peak >= thresholds['factor'] * normal and not reasons:
        reasons.append('%d requests in one minute, %.0f times the normal %.1f per minute'
                       % (peak, peak / normal, normal))
    if stats['login'] > thresholds['login']:
        reasons.append('%d requests to login pages such as wp-login.php or xmlrpc.php (alert above %d)'
                       % (stats['login'], thresholds['login']))
    if modsec > thresholds['modsec']:
        reasons.append('%d requests blocked by ModSecurity (alert above %d)' % (modsec, thresholds['modsec']))
    if bans > thresholds['bans']:
        reasons.append('%d addresses that sent requests to the site were banned by fail2ban (alert above %d)'
                       % (bans, thresholds['bans']))
    if not reasons:   # learn the normal rate from quiet intervals only
        samples = baseline.get('samples', 0)
        baseline['rpm'] = average if not samples else 0.9 * normal + 0.1 * average
        baseline['samples'] = min(samples + 1, 10000)
    return reasons, baseline


def parse_modsec(lines):
    """{host: blocked requests} from ModSecurity audit log lines (Serial or JSON format)."""
    counts = {}
    host, blocked = None, False

    def finish():
        if host and blocked:
            counts[host] = counts.get(host, 0) + 1

    for line in lines:
        stripped = line.strip()
        if stripped.startswith('{'):
            try:
                entry = json.loads(stripped).get('transaction', {})
                headers = {k.lower(): v for k, v in (entry.get('request', {}).get('headers') or {}).items()}
                code = (entry.get('response') or {}).get('http_code')
                if headers.get('host') and (code in (403, 406) or entry.get('messages')):
                    name = str(headers['host']).split(':')[0].lower()
                    counts[name] = counts.get(name, 0) + 1
            except (ValueError, AttributeError):
                pass
            continue
        marker = re.match(r'^--[0-9A-Za-z]+-([A-Z])--$', stripped)
        if marker:
            if marker.group(1) == 'A':
                finish()
                host, blocked = None, False
            elif marker.group(1) == 'Z':
                finish()
                host, blocked = None, False
            continue
        if host is None and stripped.lower().startswith('host:'):
            host = stripped.split(':', 1)[1].strip().split(':')[0].lower()
        elif 'Access denied' in stripped or re.match(r'^HTTP/\d(\.\d)? 403\b', stripped):
            blocked = True
    finish()
    return counts


def parse_bans(lines, now, window=WINDOW):
    """Addresses banned by fail2ban in the last `window` seconds (log times are local)."""
    banned = set()
    for line in lines:
        match = BAN_RE.match(line)
        if not match:
            continue
        try:
            ts = time.mktime(time.strptime(match.group(1), '%Y-%m-%d %H:%M:%S'))
        except ValueError:
            continue
        if ts >= now - window:
            banned.add(match.group(2))
    return banned


# ----------------------------------------------------------------------------- resources

def proc_totals(proc='/proc'):
    """Per uid: CPU ticks (own and reaped children), resident memory KB and tasks. Needs root."""
    totals = {}
    try:
        pids = [name for name in os.listdir(proc) if name.isdigit()]
    except OSError:
        return totals
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, 'status')) as handle:
                fields = dict(line.split(':', 1) for line in handle if ':' in line)
            with open(os.path.join(proc, pid, 'stat')) as handle:
                stat = handle.read()
            uid = int(fields['Uid'].split()[0])
            values = stat[stat.rindex(')') + 2:].split()
            ticks = sum(int(v) for v in values[11:15])   # utime stime cutime cstime
        except (OSError, KeyError, ValueError, IndexError):
            continue
        entry = totals.setdefault(uid, {'ticks': 0, 'rss_kb': 0, 'tasks': 0})
        entry['ticks'] += ticks
        entry['tasks'] += _first_int(fields.get('Threads')) or 1
        entry['rss_kb'] += _first_int(fields.get('VmRSS'))
    return totals


def _first_int(value):
    try:
        return int((value or '0').split()[0])
    except (ValueError, IndexError):
        return 0


def resource_levels(usage, limits, previous=None, now=None, clock=100):
    """{kind: percent} for cpu, memory, processes, disk. usage: {'ticks', 'rss_kb', 'tasks', 'disk_kb'};
    limits: {'cpu_cores', 'memory_mb', 'processes', 'disk_mb'}; previous: {'ticks', 'time'} of the last run."""
    levels = {}
    if previous and usage.get('ticks') is not None and now and now > previous.get('time', now):
        used = max(0, usage['ticks'] - previous.get('ticks', 0)) / float(clock)
        cores = max(1, limits.get('cpu_cores') or 1)
        levels['cpu'] = int(round(100.0 * used / ((now - previous['time']) * cores)))
    if limits.get('memory_mb') and usage.get('rss_kb') is not None:
        levels['memory'] = int(round(100.0 * usage['rss_kb'] / 1024.0 / limits['memory_mb']))
    if limits.get('processes') and usage.get('tasks') is not None:
        levels['processes'] = int(round(100.0 * usage['tasks'] / limits['processes']))
    if limits.get('disk_mb') and usage.get('disk_kb') is not None:
        levels['disk'] = int(round(100.0 * usage['disk_kb'] / 1024.0 / limits['disk_mb']))
    return levels


RESOURCE_LABEL = {'cpu': 'CPU', 'memory': 'Memory', 'processes': 'Processes', 'disk': 'Disk quota'}
RESOURCE_DETAIL = {
    'cpu': 'of the CPU in its package',
    'memory': 'of the memory in its package',
    'processes': 'of its process limit',
    'disk': 'of its disk quota',
}


def resource_alerts(levels, thresholds, previous_states):
    """[(kind, state, percent, threshold)] to send: 'high' at the threshold, 'ok' when 5 points below
    after an alert (hysteresis), nothing in between."""
    out = []
    for kind, percent in levels.items():
        limit = thresholds.get(kind)
        if limit is None:
            continue
        if percent >= limit:
            out.append((kind, 'high', percent, limit))
        elif previous_states.get(kind) == 'high' and percent <= limit - HYSTERESIS:
            out.append((kind, 'ok', percent, limit))
    return out


# ----------------------------------------------------------------------------- the check

def _load_global():
    try:
        with open(STATE_FILE) as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_global(data):
    os.makedirs(os.path.dirname(STATE_FILE), mode=0o700, exist_ok=True)
    with open(STATE_FILE + '.tmp', 'w') as handle:
        json.dump(data, handle)
    os.replace(STATE_FILE + '.tmp', STATE_FILE)


def site_rows(domains):
    """{domain: {user, master, owner_id, kind, limits}} from the panel database and Resource Limits."""
    from universalAddons import django_env
    django_env.setup()
    from websiteFunctions.models import ChildDomains, Websites
    rows = {}
    try:
        from universalAddons.limits import service as limits
        store, du = limits.load_store(), limits.load_du_cache()
        host = limits.host_resources()
        defaults = limits.default_limits(host['total_mb'], host['cores'])
    except Exception:
        limits = store = None
        du, defaults = {}, {}
    for site in Websites.objects.select_related('package').filter(domain__in=list(domains)):
        package = site.package
        proc_hard = package.procHardLimit
        if limits is not None and store is not None:
            try:
                effective, source = limits.effective(package.packageName, site.domain, store, defaults)
                if source.get('proc_hard') in ('package', 'site'):
                    proc_hard = effective['proc_hard']
            except Exception:
                pass
        usage = du.get(site.domain) if isinstance(du, dict) else None
        rows[site.domain] = {'user': site.externalApp, 'master': site.domain, 'owner_id': site.admin_id,
                             'kind': 'website',
                             'disk_kb': usage.get('kb') if isinstance(usage, dict) else None,
                             'limits': {'cpu_cores': package.cpuCores, 'memory_mb': package.memoryLimitMB,
                                        'processes': proc_hard, 'disk_mb': package.diskSpace}}
    for child in ChildDomains.objects.select_related('master').filter(domain__in=list(domains)):
        rows[child.domain] = {'user': child.master.externalApp, 'master': child.master.domain,
                              'owner_id': child.master.admin_id, 'kind': 'child', 'limits': {}}
    return rows


def _uid(user):
    import pwd
    try:
        return pwd.getpwnam(user).pw_uid
    except (KeyError, TypeError):
        return None


def check_resources(record, row, totals, check_state, now, send):
    usage = dict(totals.get(_uid(row['user'])) or {}, disk_kb=row.get('disk_kb'))
    previous = check_state.get('cpu')
    levels = resource_levels(usage, row['limits'], previous, now)
    if usage.get('ticks') is not None:
        check_state['cpu'] = {'ticks': usage['ticks'], 'time': now}
    states = check_state.setdefault('resources', {})
    sent = 0
    for kind, state, percent, limit in resource_alerts(levels, record['resources'], states):
        states[kind] = state
        if state == 'high':
            title = '%s at %d%% of the limit' % (RESOURCE_LABEL[kind], percent)
            body = ('%s uses %d%% %s (alert at %d%%). The site may slow down or fail when it reaches the limit; '
                    'look for heavy pages, stuck processes or large files, or move it to a bigger package.'
                    % (record['domain'], percent, RESOURCE_DETAIL[kind], limit))
        else:
            title = '%s back to %d%%' % (RESOURCE_LABEL[kind], percent)
            body = '%s now uses %d%% %s.' % (record['domain'], percent, RESOURCE_DETAIL[kind])
        outcome = send(record['domain'], 'resources', title, body, 'warning' if state == 'high' else 'info',
                       key='res:%s' % kind, state=state, recovery=state == 'ok', window=RESOURCE_WINDOW)
        sent += (outcome or {}).get('sent', 0)
    return sent


def check_attack(record, row, check_state, now, send, modsec_counts, banned, log_root='/home'):
    path = os.path.join(log_root, row['master'], 'logs', '%s.access_log' % record['domain'])
    lines, position = read_new(path, check_state.get('access'))
    check_state['access'] = position
    stats = parse_access(lines, now)
    hosts = (record['domain'], 'www.' + record['domain'])
    modsec = sum(modsec_counts.get(h, 0) for h in hosts)
    bans = len(banned & stats['ips'])
    reasons, check_state['baseline'] = detect_attack(stats, check_state.get('baseline'), record['attack'], modsec, bans)
    if not reasons:
        return 0
    body = ('%s may be under attack. In the last minutes:\n%s\n\nTop client addresses are in the access log '
            '(/home/%s/logs/%s.access_log). Consider blocking them, turning on the ModSecurity rules or a '
            'CDN, and making sure logins use strong passwords.'
            % (record['domain'], '\n'.join('- ' + r for r in reasons), row['master'], record['domain']))
    outcome = send(record['domain'], 'attack', 'Possible attack', body, 'error', key='attack', state='attack',
                   window=ATTACK_WINDOW)
    return (outcome or {}).get('sent', 0)


def scans_for(domain, after_pk, since):
    """[(pk, scan_id, findings)] of completed AI Scanner scans of `domain` newer than after_pk."""
    from universalAddons import django_env
    django_env.setup()
    from datetime import datetime, timezone
    from aiScanner.models import ScanHistory
    rows = ScanHistory.objects.filter(domain=domain, status='completed', pk__gt=after_pk or 0,
                                      completed_at__gte=datetime.fromtimestamp(since or 0, timezone.utc)).order_by('pk')
    return [(scan.pk, scan.scan_id, scan.findings) for scan in rows[:20]]


def malware_message(domain, findings):
    """(count, body) for findings of medium severity or worse."""
    serious = [f for f in findings or [] if isinstance(f, dict)
               and SEVERITY_RANK.get(str(f.get('severity', '')).lower(), 0) >= SEVERITY_RANK['medium']]
    if not serious:
        return 0, ''
    serious.sort(key=lambda f: -SEVERITY_RANK.get(str(f.get('severity')).lower(), 0))
    lines = ['- [%s] %s%s: %s' % (str(f.get('severity')).upper(), f.get('file', '?'),
                                  (':%s' % f['line']) if f.get('line') else '', str(f.get('reason', ''))[:200])
             for f in serious[:15]]
    more = len(serious) - 15
    return len(serious), ('The AI Scanner found %d suspicious file finding(s) of medium severity or worse on %s:\n%s%s\n\n'
                          'Open AI Scanner in IndiansCloud for the full report and the suggested actions.'
                          % (len(serious), domain, '\n'.join(lines), ('\n... and %d more' % more) if more > 0 else ''))


def check_malware(record, check_state, send, scans=scans_for):
    sent = 0
    for pk, scan_id, findings in scans(record['domain'], check_state.get('malware_pk', 0), record.get('created')):
        check_state['malware_pk'] = pk
        count, body = malware_message(record['domain'], findings)
        if count:
            outcome = send(record['domain'], 'malware', 'Malware found (%d finding%s)' % (count, '' if count == 1 else 's'),
                           body, 'critical', key='malware:%s' % scan_id, state='found', window=30 * 86400)
            sent += (outcome or {}).get('sent', 0)
    return sent


def site_check(now=None, records=None, rows=None, totals=None, send=None, modsec_lines=None, ban_lines=None,
               scans=scans_for, log_root='/home'):
    now = time.time() if now is None else now
    records = sites.active_records() if records is None else records
    if not records:
        return {'checked': 0}
    send = send or sites.send_event
    rows = site_rows([r['domain'] for r in records]) if rows is None else rows
    totals = proc_totals() if totals is None else totals
    global_state = _load_global()
    if modsec_lines is None:
        modsec_lines, global_state['modsec'] = read_new(MODSEC_LOG, global_state.get('modsec'))
    if ban_lines is None:
        ban_lines, global_state['fail2ban'] = read_new(FAIL2BAN_LOG, global_state.get('fail2ban'))
    modsec_counts = parse_modsec(modsec_lines)
    banned = parse_bans(ban_lines, now)
    result = {'checked': 0, 'sent': 0, 'errors': []}
    for record in records:
        row = rows.get(record['domain'])
        if not row:
            continue
        domain = record['domain']
        with sites.locked(domain):
            data = sites.load_state(domain)
            check_state = data['checks']
        try:
            if row['kind'] == 'website':
                result['sent'] += check_resources(record, row, totals, check_state, now, send)
            result['sent'] += check_attack(record, row, check_state, now, send, modsec_counts, banned, log_root)
            result['sent'] += check_malware(record, check_state, send, scans)
        except Exception as exc:
            result['errors'].append('%s: %s' % (domain, str(exc)[:200]))
        with sites.locked(domain):
            data = sites.load_state(domain)
            data['checks'] = check_state
            sites.save_state(domain, data)
        result['checked'] += 1
    try:
        _save_global(global_state)
    except OSError:
        pass
    return result
