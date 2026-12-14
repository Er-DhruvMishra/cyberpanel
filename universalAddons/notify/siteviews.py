"""Website update e-mails: the per-site settings page (/addons/site-notifications/?site=) and the
public unsubscribe link.

The settings belong to the site: its owner, the reseller who owns that owner, and administrators
may change them (ACLManager.checkOwnership, as everywhere else); the add-on switch is the
notification centre's (notify_for_users, on by default). The unsubscribe link needs no login: a
signed, expiring token (notify.sites.make_token) names the site, and the page asks for one click
before it unsubscribes (so mail scanners that open links do not unsubscribe anyone).
"""
import time

from django.http import HttpResponse
from django.template.loader import render_to_string
from django.views.decorators.csrf import csrf_exempt

from universalAddons.access import error, ok, site_api, site_page
from universalAddons.notify import sites
from universalAddons.siteinfo import DOMAIN_RE

FEATURE = 'notify_for_users'


def _site(data, context):
    domain = sites.clean_domain(data.get('site'))
    return context.require_site(domain)


def _uptime():
    from universalAddons.uptime import service
    return service


def _guard(func):
    try:
        return ok(result=func())
    except sites.SiteNotifyError as exc:
        return error(str(exc), status=400)
    except PermissionError as exc:   # an OSError too: not a storage problem
        return error(str(exc), status=403)
    except OSError as exc:
        return error('The settings could not be read or saved (%s).' % (exc.strerror or exc))


def _view(domain):
    view = sites.public_view(domain)
    monitor = None
    if view.get('monitor_id'):
        try:
            service = _uptime()
            with service.opened() as db:
                row = service.get(db, view['monitor_id'])
                if row:
                    monitor = {'id': row['id'], 'state': row['state'], 'waiting': bool(row['wait_ready']),
                               'target': row['target'], 'last_error': row['last_error'],
                               'uptime_30d': service.uptime_percent(db, row['id'], time.time() - 30 * 86400)}
        except Exception:
            monitor = None
    view['monitor'] = monitor
    return view


def page(request):
    def values(is_admin):
        wanted = str(request.GET.get('site', '')).strip().lower()
        return {'site': wanted if DOMAIN_RE.match(wanted) else ''}
    return site_page(request, 'universalAddons/site_notifications.html', FEATURE, values)


@site_api(FEATURE)
def overview(request, data, context):
    return _guard(lambda: _view(_site(data, context)))


def _make_monitor(record, info):
    service = _uptime()
    with service.opened() as db:
        return service.save_site_monitor(db, info.get('owner_id') or record.get('owner_id'), record['domain'],
                                         https=bool(info.get('ssl')), down_minutes=record['down_minutes'],
                                         monitor_id=record.get('monitor_id'))


@site_api(FEATURE)
def subscribe(request, data, context):
    """Turn update e-mails on for an existing website or child domain."""
    def run():
        domain = _site(data, context)
        info = sites.site_lookup(domain)
        if info is None:
            raise sites.SiteNotifyError('Unknown site.')
        record = sites.subscribe(domain, data.get('email'), owner_id=info['owner_id'], created_by=int(context.user_id),
                                 kind=info['kind'], master=info['master'], website_id=info['website_id'],
                                 child_id=info.get('child_id'))
        try:
            sites.set_monitor(domain, _make_monitor(record, info))
        except Exception:
            pass   # the e-mails work without the monitor; "down" and monthly need it
        return _view(domain)
    return _guard(run)


@site_api(FEATURE)
def save(request, data, context):
    def run():
        domain = _site(data, context)
        record = sites.update_settings(domain, data.get('settings') or {})
        if record.get('monitor_id'):
            try:
                service = _uptime()
                with service.opened() as db:
                    service.set_site_threshold(db, record['monitor_id'], domain, record['down_minutes'])
            except Exception:
                pass
        return _view(domain)
    return _guard(run)


@site_api(FEATURE)
def test(request, data, context):
    return _guard(lambda: sites.send_test(_site(data, context)))


def _drop_monitor(before):
    if before and before.get('monitor_id'):
        try:
            service = _uptime()
            with service.opened() as db:
                service.delete_site_monitor(db, before['monitor_id'], before['domain'])
        except Exception:
            pass


@site_api(FEATURE)
def unsubscribe(request, data, context):
    def run():
        domain = _site(data, context)
        _drop_monitor(sites.unsubscribe(domain))
        return _view(domain)
    return _guard(run)


@csrf_exempt
def public_unsubscribe(request):
    """No login: the signed token decides. GET shows a confirmation, POST unsubscribes. Mail clients'
    one-click unsubscribe (RFC 8058) POSTs here with the token in the query string."""
    token = request.POST.get('t') or request.GET.get('t') or ''
    values = {'done': False, 'error': '', 'domain': '', 'token': ''}
    try:
        domain, record = sites.check_token(token)
        values.update(domain=domain, token=token)
        if record is None:
            values['done'] = True   # already off
        elif request.method == 'POST':
            _drop_monitor(sites.unsubscribe(domain))
            values['done'] = True
    except sites.TokenError as exc:
        values['error'] = str(exc)
    except Exception:
        values['error'] = 'The request could not be completed. Try again later.'
    if request.method == 'POST' and request.POST.get('List-Unsubscribe') == 'One-Click':
        return HttpResponse('Unsubscribed.' if values['done'] else values['error'], status=200 if values['done'] else 400,
                            content_type='text/plain; charset=utf-8')
    # Rendered without the request: no panel context processors (and no database) on a public page.
    return HttpResponse(render_to_string('universalAddons/site_unsubscribe.html', values),
                        status=400 if values['error'] else 200)
