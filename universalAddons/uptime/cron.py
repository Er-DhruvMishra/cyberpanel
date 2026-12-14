#!/usr/local/CyberCP/bin/python
"""Minute cron for uptime checks, queued notifications and website update e-mails (creation reports,
monthly summaries, queued website changes). Runs as the panel user, never as root.

/etc/cron.d/cyberpanel-universal-uptime:
  * * * * * cyberpanel /usr/local/CyberCP/bin/python /usr/local/CyberCP/universalAddons/uptime/cron.py >/dev/null 2>&1
"""
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

PANEL_USER = 'cyberpanel'
LOCK = os.environ.get('UA_UPTIME_LOCK', '/home/cyberpanel/ua-uptime/cron.lock')


def drop_root():
    """Started as root by mistake: become the panel user before touching anything."""
    if os.geteuid() != 0:
        return
    import pwd
    entry = pwd.getpwnam(PANEL_USER)
    os.setgroups([])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    os.environ['HOME'] = entry.pw_dir


def main():
    drop_root()
    os.umask(0o077)
    import fcntl
    from universalAddons.notify import service as notify
    from universalAddons.uptime import service
    os.makedirs(os.path.dirname(LOCK), mode=0o700, exist_ok=True)
    handle = open(LOCK, 'a')
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0   # the previous run is still busy
    try:
        os.nice(10)
    except OSError:
        pass
    now = time.time()
    with service.opened() as db:
        _guarded(site_tasks, db, now, service)
        service.run_due(db, now)
        last = db.execute("SELECT value FROM meta WHERE key = 'pruned'").fetchone()
        if not last or now - float(last[0]) > 3600:
            service.prune(db, now)
            db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('pruned', ?)", (str(now),))
            _guarded(site_sweep, db, service)
    notify.flush_outbox()
    _guarded(site_flush)
    return 0


def _guarded(func, *args):
    try:
        return func(*args)
    except Exception:
        return None   # website update e-mails never stop the uptime checks


def site_tasks(db, now, service):
    """Websites with update e-mails on: finish the subscriptions of websites whose creation ended
    (monitor and creation report), and on the 1st the monthly uptime summaries."""
    from universalAddons.notify import sites
    if not sites.list_domains():
        return
    sites.process_pending(now, monitor_maker=lambda record, info: service.save_site_monitor(
        db, info.get('owner_id') or record['owner_id'], record['domain'], https=record['pending'].get('ssl') == 'issued',
        down_minutes=record['down_minutes']))
    sites.retry_reports(now)
    sites.send_monthly(db, now)


def site_sweep(db, service):
    from universalAddons.notify import sites
    if sites.list_domains():
        sites.sweep(monitor_remover=lambda monitor_id, domain: service.delete_site_monitor(db, monitor_id, domain))


def site_flush():
    from universalAddons.notify import sites
    sites.flush()


if __name__ == '__main__':
    sys.exit(main())
