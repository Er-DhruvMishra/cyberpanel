"""Guarded hooks that panel code paths call so per-website subscribers hear about changes.

Every function here catches every error and returns at once when the site has no subscription:
a notification problem never breaks the action that called it. Nothing here sends mail or opens
the network; events are queued for the minute cron (notify.sites.flush). Callers:

  websiteFunctions/website.py  subscribe at Create Website / Create Domain, PHP change, suspend
  plogical/virtualHostUtilities.py  website / child domain creation finished
  plogical/sslUtilities.py  certificate issued, renewed, failed
  plogical/acl.py  ReplaceDocRoot (document root changed)
  plogical/applicationInstaller.py  WordPress installed by the panel installer
  universalAddons/runner.py  add-on actions: apps, git deploy, Laravel, WordPress, App Catalogue, Site Tools
"""
import time


def _sites():
    from universalAddons.notify import sites
    return sites


def emit(domain, event, title, body='', severity='info', key=None, state=None, window=None, recovery=False):
    try:
        return _sites().queue(domain, event, title, body, severity, key=key, state=state, recovery=recovery,
                              window=window)
    except Exception:
        return False


def change(domain, title, body='', severity='info', kind='change', state=None, window=None, key=None):
    """A website change: every one goes out (only the per-site hourly rate limit applies)."""
    return emit(domain, 'changes', title, body or title + '.', severity,
                key=key or '%s:%d' % (kind, time.time_ns()), state=state or 'done', window=window)


# ----------------------------------------------------------------------------- creation

def wants_updates(data):
    """The Create Website / Create Domain checkbox (and the API's notifyEmail): on unless sent as off."""
    if 'notifyUpdates' in data:
        return data['notifyUpdates'] not in (0, '0', False, 'false', None, '')
    return bool(data.get('notifyEmail'))


def subscribe_new_site(domain, email, owner_id=None, created_by=None, status_path=None, ssl=1, kind='website',
                       master=None):
    """Called when a website or child domain creation starts with the box ticked: the subscription
    waits ('pending') until the creation finishes. Returns True when saved."""
    try:
        _sites().subscribe(domain, email, owner_id=owner_id, created_by=created_by, kind=kind, master=master,
                           pending={'status_path': status_path or '', 'ssl_requested': bool(ssl)})
        return True
    except Exception:
        return False


def creation_finished(domain):
    """Root side, at the end of a successful creation (the report goes out from the minute cron)."""
    try:
        return _sites().update_pending(domain, finished=int(time.time()))
    except Exception:
        return False


# ----------------------------------------------------------------------------- SSL

def ssl_outcome(result):
    """'issued', 'renewed', 'pending' (self-signed until DNS points here) or 'failed'."""
    try:
        code = result[0]
        meta = result[2] if len(result) > 2 and isinstance(result[2], dict) else {}
    except (TypeError, IndexError, KeyError):
        return 'failed'
    if code == 1:
        return 'renewed' if meta.get('outcome') == 'renewed' else 'issued'
    if code == 2 and meta.get('outcome') == 'self_signed':
        return 'pending'
    return 'failed'


def ssl_result(domain, result):
    """Root side, after every certificate request for a domain (creation, manual, the daily renewal)."""
    try:
        sites = _sites()
        if not sites.exists(domain):
            return False
        record = sites.load(domain)
        outcome = ssl_outcome(result)
        if record['status'] == 'pending':
            return sites.update_pending(domain, ssl=outcome)
        if record['status'] != 'active':
            return False
        message = str(result[1]) if isinstance(result, (list, tuple)) and len(result) > 1 else ''
        if outcome in ('issued', 'renewed'):
            ok = emit(domain, 'changes', 'SSL certificate %s' % outcome,
                      "A Let's Encrypt certificate was %s for %s; the site is served over https://." % (outcome, domain),
                      'info', key='ssl', state=outcome if outcome == 'issued' else 'renewed:%s' % time.strftime('%Y-%m-%d'))
            _note_https(domain)
            return ok
        return emit(domain, 'changes', 'SSL certificate could not be issued',
                    'The certificate request for %s failed: %s\n\nThis usually means the domain does not point to this '
                    'server yet. IndiansCloud retries every day; you can also issue SSL from the website\'s page once '
                    'the DNS is right.' % (domain, message or 'no details'), 'warning', key='ssl',
                    state='pending' if outcome == 'pending' else 'failed', window=7 * 86400)
    except Exception:
        return False


def _note_https(domain):
    """Ask the minute cron to check the site's uptime monitor over https:// (the uptime database
    belongs to the panel user; root never opens it)."""
    try:
        sites = _sites()
        import os
        from universalAddons.notify import service
        service._write_private(os.path.join(service._dir('site-outbox'), '%020d-https.json' % time.time_ns()),
                               {'https': sites.clean_domain(domain), 'queued': int(time.time())})
    except Exception:
        pass


# ----------------------------------------------------------------------------- panel changes

def php_changed(domain, version):
    return change(domain, 'PHP version changed to %s' % version,
                  'The PHP version of %s is now %s.' % (domain, version), kind='php')


def status_changed(domain, state):
    if state == 'Suspend':
        return change(domain, 'Website suspended', '%s was suspended: visitors now see the suspension page.' % domain,
                      'warning', kind='suspend')
    if state == 'Unsuspend':
        return change(domain, 'Website unsuspended', '%s was unsuspended and serves its own pages again.' % domain,
                      kind='suspend')
    return False


def docroot_changed(domain, new_root, previous=''):
    return change(domain, 'Document root changed', 'The document root of %s is now %s%s.'
                  % (domain, new_root, (' (it was %s)' % previous) if previous else ''), kind='docroot')


def wordpress_installed(domain, url=''):
    return change(domain, 'WordPress installed', 'WordPress was installed on %s%s.'
                  % (domain, (' at %s' % url) if url else ''), kind='wordpress')


# ----------------------------------------------------------------------------- add-on actions

def _job_ok(result, error):
    if error is not None:
        return False, str(error)
    if isinstance(result, dict) and 'state' in result:
        return result.get('state') == 'done', str(result.get('error') or '')
    return True, ''


def _staging_live(staging):
    from universalAddons.sitetools import actions as st
    return st._pair(staging)['live']


def describe_action(module, action, args, result, error):
    """(domain, title, body, severity, kind) for the add-on actions that change a website, else None."""
    args = args or {}
    ok, detail = _job_ok(result, error)
    domain = args.get('domain')
    fail = 'warning'
    if module == 'apps' and action == 'control':
        verb = {'start': 'started', 'stop': 'stopped', 'restart': 'restarted'}.get(args.get('action'))
        if not verb:
            return None
        if ok:
            return domain, 'App %s %s' % (args.get('app_id'), verb), 'The app %s on %s was %s.' % (
                args.get('app_id'), domain, verb), 'info', 'app'
        return domain, 'App %s could not be %s' % (args.get('app_id'), verb), detail, fail, 'app'
    if module == 'apps' and action == 'deploy_run':
        if ok:
            return domain, 'App %s deployed' % args.get('app_id'), 'The app %s on %s was deployed and started.' % (
                args.get('app_id'), domain), 'info', 'app'
        return domain, 'App %s deploy failed' % args.get('app_id'), detail, fail, 'app'
    if module == 'apps' and action == 'delete' and ok:
        return domain, 'App %s removed' % args.get('app_id'), 'The app %s on %s was removed.' % (
            args.get('app_id'), domain), 'info', 'app'
    if module == 'gitdeploy' and action == 'deploy_run':
        outcome = (result or {}).get('result') if isinstance(result, dict) else None
        if ok and isinstance(outcome, dict) and outcome.get('queued') is not None and len(outcome) == 1:
            return None   # waited behind another deploy; that one reports
        steps = outcome.values() if isinstance(outcome, dict) else []
        commit = next((s.get('commit') for s in steps if isinstance(s, dict) and s.get('commit')), '')
        rollback = args.get('trigger') == 'rollback'
        if ok:
            return domain, 'Git %s done' % ('rollback' if rollback else 'deploy'), '%s of %s finished%s.' % (
                'The rollback' if rollback else 'The deploy', domain, (' (commit %s)' % commit[:12]) if commit else ''), \
                'info', 'git'
        return domain, 'Git %s failed' % ('rollback' if rollback else 'deploy'), detail, fail, 'git'
    if module == 'laravel' and action == 'install_run':
        where = args.get('path') or 'the document root'
        if ok:
            return domain, 'Laravel installed', 'A Laravel app was created in %s of %s.' % (where, domain), 'info', 'laravel'
        return domain, 'Laravel install failed', detail, fail, 'laravel'
    if module == 'laravel' and action in ('point_public', 'restore_public') and ok and isinstance(result, dict):
        if action == 'point_public' and result.get('method') == 'vhost' and result.get('previous'):
            return domain, 'Document root changed', result.get('detail', ''), 'info', 'docroot'
        if action == 'restore_public' and any('document root' in d for d in result.get('done', [])):
            return domain, 'Document root changed', '; '.join(result['done']).capitalize() + '.', 'info', 'docroot'
        return None
    if module == 'wordpress' and action == 'install_run':
        if ok:
            return domain, 'WordPress installed', 'WordPress was installed on %s.' % domain, 'info', 'wordpress'
        return domain, 'WordPress install failed', detail, fail, 'wordpress'
    if module == 'appcatalog' and action == 'install_run':
        app = (args.get('request') or {}).get('app', 'app') if isinstance(args.get('request'), dict) else 'app'
        if ok:
            return domain, '%s installed' % str(app).capitalize(), '%s was installed on %s.' % (
                str(app).capitalize(), domain), 'info', 'install'
        return domain, '%s install failed' % str(app).capitalize(), detail, fail, 'install'
    if module == 'sitetools' and action == 'push_run':
        live = _staging_live(args.get('staging'))
        if ok:
            return live, 'Staging copy pushed live', 'The staging copy %s was pushed to %s.' % (
                args.get('staging'), live), 'info', 'staging'
        return live, 'Staging push failed', detail, fail, 'staging'
    if module == 'sitetools' and action == 'restore_run':
        if ok:
            return domain, 'Backup restored', 'The Site Tools backup %s was restored on %s.' % (
                args.get('backup_id'), domain), 'info', 'restore'
        return domain, 'Backup restore failed', detail, fail, 'restore'
    return None


WATCHED = {('apps', 'control'), ('apps', 'deploy_run'), ('apps', 'delete'), ('gitdeploy', 'deploy_run'),
           ('laravel', 'install_run'), ('laravel', 'point_public'), ('laravel', 'restore_public'),
           ('wordpress', 'install_run'), ('appcatalog', 'install_run'), ('sitetools', 'push_run'),
           ('sitetools', 'restore_run')}


def after_action(module, action, args, result=None, error=None):
    """runner.py calls this after every root-side add-on action."""
    if (module, action) not in WATCHED:
        return False
    try:
        described = describe_action(module, action, args, result, error)
        if not described or not described[0]:
            return False
        domain, title, body, severity, kind = described
        return change(domain, title, body, severity, kind=kind)
    except Exception:
        return False
