#!/usr/local/CyberCP/bin/python
"""Root-side entry point for add-on actions. See privileged.py.

Usage: runner.py <module> <action> <base64-json-args>
Prints one line: @@UA-RESULT@@{"ok": true, "result": ...} or {"ok": false, "error": "..."}.
"""
import importlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from universalAddons.privileged import MARKER, decode_args, read_spool_args  # noqa: E402

# module -> python module exposing ACTIONS = {name: callable(**args)}
MODULES = {
    'emaildebug': 'universalAddons.emaildebug.actions',
    'rootfm': 'universalAddons.rootfm.actions',
    'rspamd': 'universalAddons.rspamd.actions',
    'sslv2': 'universalAddons.sslv2.actions',
    'backupv2': 'universalAddons.backupv2.actions',
    'destinations': 'universalAddons.destinations.actions',
    'wordpress': 'universalAddons.wordpress.actions',
    'htaccess': 'universalAddons.htaccess.actions',
    'apps': 'universalAddons.apps.actions',
    'mssql': 'universalAddons.mssql.actions',
    'storage': 'universalAddons.storage.actions',
    'emaillimits': 'universalAddons.emaillimits.actions',
    'sshsec': 'universalAddons.sshsec.actions',
    'smtprelay': 'universalAddons.smtprelay.actions',
    'mysqlmgr': 'universalAddons.mysqlmgr.actions',
    'roundcube': 'universalAddons.roundcube.actions',
    'limits': 'universalAddons.limits.actions',
    'apache': 'universalAddons.apache.actions',
    'webterm': 'universalAddons.webterm.actions',
    'appsvc': 'universalAddons.appsvc.actions',
    'cloudflare': 'universalAddons.cloudflare.actions',
    'laravel': 'universalAddons.laravel.actions',
    'gitdeploy': 'universalAddons.gitdeploy.actions',
    'sitetools': 'universalAddons.sitetools.actions',
    'autoresponder': 'universalAddons.autoresponder.actions',
    'appcatalog': 'universalAddons.appcatalog.actions',
    'notify': 'universalAddons.notify.actions',
    'visitstats': 'universalAddons.visitstats.actions',
    'pgsql': 'universalAddons.pgsql.actions',
    'dnstools': 'universalAddons.dnstools.actions',
    'bans': 'universalAddons.bans.actions',
    'hub': 'universalAddons.hub_actions',
}


def run(argv):
    if len(argv) == 5 and argv[3] == '--spool':
        _, module, action, _, spool_id = argv
        args = read_spool_args(spool_id)
    elif len(argv) == 4:
        _, module, action, token = argv
        args = decode_args(token)
    else:
        raise ValueError('usage: runner.py <module> <action> <args> | --spool <id>')
    if module not in MODULES:
        raise ValueError('Unknown module.')
    actions = importlib.import_module(MODULES[module]).ACTIONS
    if action not in actions:
        raise ValueError('Unknown action.')
    try:
        result = actions[action](**args)
    except Exception as exc:
        _after(module, action, args, None, exc)
        raise
    _after(module, action, args, result, None)
    return result


def _after(module, action, args, result, error):
    """Website update e-mails for actions that change a site (queued; never affects the action)."""
    try:
        from universalAddons.notify import sitehooks
        sitehooks.after_action(module, action, args, result, error)
    except Exception:
        pass


def main(argv=None):
    try:
        payload = {'ok': True, 'result': run(argv or sys.argv)}
        code = 0
    except Exception as exc:  # report every failure as JSON for the web process
        payload = {'ok': False, 'error': str(exc)[:2000]}
        code = 1
    sys.stdout.write(MARKER + json.dumps(payload, default=str) + '\n')
    sys.stdout.flush()
    return code


if __name__ == '__main__':
    sys.exit(main())
