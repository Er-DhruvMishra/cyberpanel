"""Root-side app hosting actions (dispatched by universalAddons/runner.py).

The web layer has already checked that the caller manages `domain`; every action here
re-checks that the app it touches belongs to that domain.
"""
import os
import shutil

from universalAddons import jobs
from universalAddons.access import DEFAULT_POLICY, POLICY_FILE, load_policy
from universalAddons.apps import runtimes as rt
from universalAddons.apps import service as svc
from universalAddons.apps.service import AppError


def _site(domain):
    from universalAddons import django_env
    django_env.setup()
    from websiteFunctions.models import ChildDomains, Websites
    domain = (domain or '').lower()
    if not svc.DOMAIN_RE.match(domain):
        raise AppError('Invalid domain.')
    try:
        site = Websites.objects.get(domain=domain)
        return {'domain': domain, 'user': site.externalApp, 'home': '/home/%s' % site.domain}
    except Websites.DoesNotExist:
        pass
    try:
        child = ChildDomains.objects.select_related('master').get(domain=domain)
    except ChildDomains.DoesNotExist:
        raise AppError('Unknown site.')
    return {'domain': domain, 'user': child.master.externalApp, 'home': '/home/%s' % child.master.domain}


def _app(app_id, domain):
    app = svc.load_apps().get(app_id)
    if not app or app['domain'] != (domain or '').lower():
        raise AppError('Unknown app.')
    return app


def _runtime(app):
    if app['kind'] == 'go' and not app.get('runtime'):
        return {}  # a compiled binary: no toolchain involved
    return rt.find(app['kind'], app['runtime'])


# ----------------------------------------------------------------------------- runtimes / policy (admin)

def runtimes_overview(include_catalogue=False):
    apps = list(svc.load_apps().values())
    installed = rt.annotate_system(rt.installed())
    for kind, entries in installed.items():
        for entry in entries:
            entry['used_by'] = _apps_using(apps, kind, entry['version'])
            entry['removable'] = not entry['used_by'] and (entry.get('source') != 'system' or entry.get('panel_installed'))
    packages = rt.panel_packages()
    for package in packages:
        package['used_by'] = _package_users(apps, package['name'])
    result = {'installed': installed, 'packages': packages, 'policy': load_policy(),
              'disk_free_mb': _disk_free_mb(rt.RUNTIME_ROOT)}
    if include_catalogue:
        result['catalogue'] = rt.catalogue()
    return result


def _apps_using(apps, kind, version):
    return sorted(a['id'] for a in apps if a['kind'] == kind and a.get('runtime') == version)


def _package_users(apps, name):
    """Apps whose next deploy needs a panel-installed OS package (Ruby: compilers and headers for native gems)."""
    if name in rt.RUBY_BUILD_PACKAGES:
        return sorted(a['id'] for a in apps if a['kind'] == 'ruby')
    return []


def _disk_free_mb(path):
    while not os.path.exists(path):
        path = os.path.dirname(path)
    usage = shutil.disk_usage(path)
    return usage.free // (1024 * 1024)


def runtime_install(kind, version, variant=''):
    needed = rt.MIN_FREE_MB.get(kind, rt.DEFAULT_MIN_FREE_MB)
    free = _disk_free_mb(rt.RUNTIME_ROOT)
    if free < needed:
        raise AppError('Installing %s needs %d MB of free disk and %d MB are free; free some space first.'
                       % (kind, needed, free))
    return jobs.spawn('apps', 'runtime_install_run', {'kind': kind, 'version': version, 'variant': variant or ''})


def runtime_install_run(job_id, kind, version, variant=''):
    title = 'Install %s %s%s' % (kind, version, ' (%s)' % variant.upper() if variant else '')
    return jobs.run_job(job_id, [(title, lambda job: rt.install(kind, version, log=job.log, variant=variant))])


def runtime_uninstall(kind, version):
    apps = list(svc.load_apps().values())
    in_use = _apps_using(apps, kind, version)
    managed = os.path.isdir(os.path.join(rt.RUNTIME_ROOT, kind, version)) or (
        kind == 'dotnet' and os.path.isdir(os.path.join(rt.RUNTIME_ROOT, 'dotnet', 'shared', 'Microsoft.NETCore.App', version)))
    system = [e for e in rt.installed().get(kind, []) if e['version'] == version and e.get('source') == 'system']
    rt.annotate_system({kind: system})
    if system and not managed:
        entry = system[0]
        if not entry.get('panel_installed'):
            raise AppError('%s %s belongs to the operating system (package %s); IndiansCloud did not install it, so it '
                           'is not removed here.' % (kind, version, entry.get('package') or 'unknown'))
        if in_use:
            raise AppError('%s %s is used by: %s' % (kind, version, ', '.join(in_use)))
        return rt.remove_package(entry['package'], [])
    return rt.uninstall(kind, version, in_use)


def package_uninstall(name):
    return rt.remove_package(name, _package_users(list(svc.load_apps().values()), name))


def save_policy(policy):
    import json
    clean = dict(DEFAULT_POLICY)
    current = load_policy()  # keys this page does not send (other modules' settings) are kept
    for key, default in DEFAULT_POLICY.items():
        value = policy.get(key, current.get(key, default))
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise AppError('%s must be true or false.' % key)
        else:
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise AppError('%s must be a number.' % key)
        clean[key] = value
    limits = {'max_apps_per_site': (0, 50), 'max_memory_mb': (64, 65536), 'default_memory_mb': (64, 65536),
              'max_cpu_percent': (5, 6400), 'max_mssql_dbs_per_site': (0, 50)}
    for key, (low, high) in limits.items():
        if not low <= clean[key] <= high:
            raise AppError('%s must be between %d and %d.' % (key, low, high))
    clean['default_memory_mb'] = min(clean['default_memory_mb'], clean['max_memory_mb'])
    os.makedirs(os.path.dirname(POLICY_FILE), exist_ok=True)
    with open(POLICY_FILE + '.tmp', 'w') as handle:
        json.dump(clean, handle, indent=2, sort_keys=True)
    os.chmod(POLICY_FILE + '.tmp', 0o644)  # read by the panel process; contains no secrets
    os.replace(POLICY_FILE + '.tmp', POLICY_FILE)
    return clean


# ----------------------------------------------------------------------------- apps

def list_apps(domains=None):
    apps = [a for a in svc.load_apps().values() if domains is None or a['domain'] in domains]
    result = []
    for app in sorted(apps, key=lambda a: (a['domain'], a['id'])):
        entry = {k: v for k, v in app.items() if k != 'env'}
        entry['env_keys'] = sorted(app.get('env', {}))
        entry['status'] = svc.status(app)
        result.append(entry)
    installed = rt.installed()
    runtimes = {k: [r['version'] for r in v] for k, v in installed.items()}
    runtimes['java_jdk'] = [r['version'] for r in installed.get('java', []) if r.get('jdk')]  # for Gradle builds
    return {'apps': result, 'runtimes': runtimes}


def save_app(domain, spec, original_id=None):
    site = _site(domain)
    apps = svc.load_apps()
    original_id = str(original_id or '').strip().lower()
    if original_id and original_id != str(spec.get('id', '')).strip().lower():
        return rename_app(original_id, domain, spec, site, apps)
    app = svc.validate(spec, site, load_policy(), apps, rt.installed())
    previous = apps.get(app['id'])
    if previous:
        app['enabled'] = previous.get('enabled', True)
    else:
        app['port'] = svc.allocate_port(apps)
        app['enabled'] = True
    if not os.path.isdir(app['dir']):
        code, out = svc.run(['sudo', '-u', app['user'], '--', 'mkdir', '-p', '-m', '0750', app['dir']])
        if code != 0:
            raise AppError('Could not create %s: %s' % (app['dir'], out.strip()))
    apps[app['id']] = app
    svc.save_apps(apps)
    _write_unit(app)
    result = {'app': {k: v for k, v in app.items() if k != 'env'}, 'created': previous is None}
    if previous and previous['domain'] != app['domain']:
        # Moved to another domain of the same website: route it there and stop serving it on the old one.
        old_domain = previous['domain']
        try:
            _sync_vhost(app['domain'])
        except AppError:
            apps[app['id']] = previous            # the new domain could not take it: keep it where it was
            svc.save_apps(apps)
            _write_unit(previous)
            raise
        try:
            _sync_vhost(old_domain)
        except AppError as exc:
            result['warning'] = 'Now served on %s, but %s could not be updated: %s' % (app['domain'], old_domain, exc)
        if app.get('enabled', True):
            svc.run(['systemctl', 'try-restart', svc.unit_name(app['id'])])
        result['moved_from'] = old_domain
    elif previous and previous.get('prefix') != app.get('prefix'):
        # A new URL path takes effect now: route it and restart so APP_BASE_PATH matches.
        try:
            _sync_vhost(app['domain'])
        except AppError:
            apps[app['id']] = previous
            svc.save_apps(apps)
            _write_unit(previous)
            raise
        if app.get('enabled', True):
            svc.run(['systemctl', 'try-restart', svc.unit_name(app['id'])])
        result['path_from'] = previous.get('prefix')
    return result


def rename_app(old_id, domain, spec, site=None, apps=None):
    """Give an app a new name (and optionally a new domain of the same website or a new path).

    The name is the app's key: its systemd unit (cp-app-<name>), environment file and proxy
    handler carry it. The files, port, environment and enabled state stay; the old unit is
    stopped and removed, the new one written and started, and every vhost involved updated.
    """
    site = site or _site(domain)
    apps = apps if apps is not None else svc.load_apps()
    old = apps.get(old_id)
    if not old:
        raise AppError('Unknown app %s.' % old_id)
    if old.get('user') != site['user'] or old.get('home') != site['home']:
        raise AppError('%s belongs to another website.' % old_id)
    new_id = str(spec.get('id', '')).strip().lower()
    if new_id in apps:
        raise AppError('An app called %s already exists.' % new_id)
    spec = dict(spec)
    spec.setdefault('dir', old['dir'])                  # keep the files where they are
    if 'env' not in spec:
        spec['env'] = old.get('env', {})
    others = {k: v for k, v in apps.items() if k != old_id}
    app = svc.validate(dict(spec, id=new_id), site, load_policy(), others, rt.installed())
    app['port'] = old['port']
    app['enabled'] = old.get('enabled', True)
    new_apps = dict(others)
    new_apps[new_id] = app
    svc.save_apps(new_apps)
    try:
        _write_unit(app)
        for d in sorted({app['domain'], old['domain']}, key=lambda x: x != app['domain']):
            _sync_vhost(d)
    except AppError:
        svc.save_apps(apps)                              # undo: back to the old name
        _remove_unit(new_id)
        _write_unit(old)
        for d in {app['domain'], old['domain']}:
            try:
                _sync_vhost(d)
            except AppError:
                pass
        raise
    svc.run(['systemctl', 'disable', '--now', svc.unit_name(old_id)])
    _remove_unit(old_id)
    if app['enabled']:
        svc.run(['systemctl', 'enable', '--now', svc.unit_name(new_id)])
    _rename_references(old_id, new_id, app['domain'])
    return {'app': {k: v for k, v in app.items() if k != 'env'}, 'created': False, 'renamed_from': old_id,
            'moved_from': old['domain'] if old['domain'] != app['domain'] else None}


def _remove_unit(app_id):
    for path in (os.path.join(svc.UNIT_DIR, svc.unit_name(app_id)), os.path.join(svc.APPS_DIR, 'env', app_id + '.env')):
        if os.path.exists(path):
            os.unlink(path)
    svc.run(['systemctl', 'daemon-reload'])
    svc.run(['systemctl', 'reset-failed', svc.unit_name(app_id)])


def _rename_references(old_id, new_id, domain):
    """Git deploy's "restart this app" step names the app: follow the rename."""
    try:
        from universalAddons.gitdeploy import service as gd
        configs = gd.load_configs()
        changed = False
        for config in configs.values():
            if isinstance(config, dict) and config.get('restart_app') == old_id:
                config['restart_app'] = new_id
                changed = True
        if changed:
            gd.save_configs(configs)
    except Exception:
        pass


def _write_unit(app):
    runtime = _runtime(app)
    unit = svc.render_unit(app, runtime, svc.systemd_version(), svc.cgroup_v2())
    env_path = os.path.join(svc.APPS_DIR, 'env', app['id'] + '.env')
    fd = os.open(env_path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as handle:
        handle.write(svc.render_env_file(app.get('env', {})))
    os.replace(env_path + '.tmp', env_path)
    with open(os.path.join(svc.UNIT_DIR, svc.unit_name(app['id'])), 'w') as handle:
        handle.write(unit)
    svc.run(['systemctl', 'daemon-reload'])


def _sync_vhost(domain):
    """Rewrite the managed proxy block of one site's vhost and gracefully restart OpenLiteSpeed."""
    from universalAddons.htaccess import service as hs
    vhost_path = os.path.join(hs.VHOSTS, domain, 'vhost.conf')
    if not os.path.isfile(vhost_path):
        raise AppError('No OpenLiteSpeed vhost for %s.' % domain)
    apps = [a for a in svc.load_apps().values() if a['domain'] == domain]
    with open(vhost_path) as handle:
        current = handle.read()
    clashes = svc.vhost_conflicts(current, apps)
    if clashes:
        raise AppError('vhost.conf already defines %s; remove it or choose another URL path.' % ', '.join(clashes))
    updated = svc.apply_to_vhost(current, apps)
    if updated == current:
        return False
    saved = hs._backup([vhost_path])
    hs._write_atomic(vhost_path, updated)
    if not hs.restart():
        hs._restore(saved)
        hs.restart()
        raise AppError('OpenLiteSpeed did not restart with the new proxy settings; the previous vhost was restored.')
    return True


def deploy_run(job_id, app_id, domain):
    app = _app(app_id, domain)

    def dependencies(job):
        if app['kind'] == 'java' and app.get('mode') == 'war':
            job.log('Embedded Tomcat: %s' % rt.ensure_webapp_runner(log=job.log))  # pinned, downloaded once
        return svc.install_dependencies(app, _runtime(app), log=job.log)

    def start(job):
        _write_unit(app)
        code, out = svc.run(['systemctl', 'enable', svc.unit_name(app['id'])])
        code, out = svc.run(['systemctl', 'restart', svc.unit_name(app['id'])])
        if code != 0:
            raise AppError('systemd could not start the app: %s' % out.strip()[-500:])
        if not svc.wait_listening(app['port']):
            job.log('\n'.join(svc.logs(app, 40)))
            raise AppError('The app did not start listening on its port within 30 s. See the log above.')
        return svc.status(app)

    def proxy(job):
        return {'vhost_changed': _sync_vhost(app['domain'])}

    return jobs.run_job(job_id, [('Install dependencies', dependencies), ('Start %s' % app['id'], start),
                                 ('Route %s%s to the app' % (app['domain'], app['prefix']), proxy)])


def deploy(app_id, domain):
    _app(app_id, domain)
    return jobs.spawn('apps', 'deploy_run', {'app_id': app_id, 'domain': domain})


def control(app_id, domain, action):
    app = _app(app_id, domain)
    if action not in ('start', 'stop', 'restart'):
        raise AppError('Invalid action.')
    if action == 'stop':
        svc.run(['systemctl', 'disable', svc.unit_name(app_id)])
    else:
        svc.run(['systemctl', 'enable', svc.unit_name(app_id)])
    code, out = svc.run(['systemctl', action, svc.unit_name(app_id)])
    if code != 0:
        raise AppError(out.strip()[-500:] or 'systemctl %s failed' % action)
    return svc.status(app)


def delete(app_id, domain, remove_files=False):
    app = _app(app_id, domain)
    svc.run(['systemctl', 'disable', '--now', svc.unit_name(app_id)])
    for path in (os.path.join(svc.UNIT_DIR, svc.unit_name(app_id)), os.path.join(svc.APPS_DIR, 'env', app_id + '.env')):
        if os.path.exists(path):
            os.unlink(path)
    svc.run(['systemctl', 'daemon-reload'])
    svc.run(['systemctl', 'reset-failed', svc.unit_name(app_id)])  # forget the stopped unit entirely
    apps = svc.load_apps()
    apps.pop(app_id, None)
    svc.save_apps(apps)
    _sync_vhost(app['domain'])
    if remove_files and app['dir'].startswith(app['home'] + '/apps/'):
        svc.run(['sudo', '-u', app['user'], '--', 'rm', '-rf', '--one-file-system', app['dir']])
    return {'deleted': app_id, 'files_removed': bool(remove_files)}


ACTIONS = {
    'runtimes': runtimes_overview,
    'runtime_install': runtime_install,
    'runtime_install_run': runtime_install_run,
    'runtime_uninstall': runtime_uninstall,
    'package_uninstall': package_uninstall,
    'save_policy': save_policy,
    'list': list_apps,
    'save': save_app,
    'deploy': deploy,
    'deploy_run': deploy_run,
    'control': control,
    'status': lambda app_id, domain: svc.status(_app(app_id, domain)),
    'logs': lambda app_id, domain, lines=200: {'lines': svc.logs(_app(app_id, domain), lines)},
    'delete': delete,
    'job': lambda job_id: jobs.status(job_id),
}
