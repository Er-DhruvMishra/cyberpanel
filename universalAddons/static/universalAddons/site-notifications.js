(function () {
    'use strict';
    var root = document.getElementById('ua-site-notify');
    if (!root || !root.dataset.site) { return; }
    var $ = function (id) { return document.getElementById(id); };
    var esc = UA.esc, base = root.dataset.base.replace(/\/$/, '') + '/ajax/', site = root.dataset.site;
    var api = function (name, body) { body = body || {}; body.site = site; return UA.api(base + name, body); };
    var ATTACK = ['rpm', 'factor', 'login', 'modsec', 'bans'], RESOURCES = ['cpu', 'memory', 'processes', 'disk'];
    var data = null;

    function render() {
        var on = data.subscribed && data.status !== 'off';
        var status = !on ? 'Update e-mails are off for ' + esc(data.domain) + '.' :
            (data.status === 'pending' ? 'Waiting for the website creation to finish; the creation report goes to ' :
                'Update e-mails go to ') + '<strong>' + esc(data.email) + '</strong>.';
        $('sn-status').innerHTML = '<p>' + status + '</p>';
        $('sn-email').value = data.email || $('sn-email').value;
        $('sn-on').textContent = on ? 'Change address' : 'Turn on';
        $('sn-test').style.display = data.status === 'active' ? '' : 'none';
        $('sn-off').style.display = on ? '' : 'none';
        $('sn-settings').style.display = on ? '' : 'none';
        $('sn-events').innerHTML = data.events.map(function (e) {
            return '<label class="ua-check"><input type="checkbox" data-event="' + esc(e.key) + '"' + (e.enabled ? ' checked' : '') +
                '> <span>' + esc(e.label) + '</span></label>';
        }).join('');
        $('sn-down').value = data.down_minutes;
        ATTACK.forEach(function (k) { $('sn-at-' + k).value = data.attack[k]; });
        RESOURCES.forEach(function (k) { $('sn-rs-' + k).value = data.resources[k]; });
        var m = data.monitor;
        $('sn-monitor').innerHTML = !m ? 'No uptime monitor yet: it is added when update e-mails are turned on.' :
            (m.waiting ? 'The uptime monitor waits until the domain points to this server or its certificate is issued (no alerts during DNS propagation).' :
                'Uptime monitor: ' + esc(m.target) + ' is <strong>' + esc(m.state) + '</strong>' +
                (m.uptime_30d !== null && m.uptime_30d !== undefined ? ', ' + esc(m.uptime_30d) + '% over 30 days' : '') + '.') +
            ' <a href="/addons/uptime/?site=' + encodeURIComponent(data.domain) + '">Uptime Monitoring</a>';
        $('sn-log').innerHTML = data.log.length ? '<table class="ua-table"><thead><tr><th>When</th><th>E-mail</th><th>Result</th></tr></thead><tbody>' +
            data.log.map(function (l) {
                return '<tr><td>' + esc(new Date(l.time * 1000).toLocaleString()) + '</td><td>' + esc(l.title) +
                    '</td><td class="ua-muted">' + esc(l.result) + '</td></tr>';
            }).join('') + '</tbody></table>' : '<p class="ua-muted">Nothing sent yet.</p>';
    }

    function load() {
        api('overview').then(function (d) { data = d.result; render(); })
            .catch(function (e) { UA.showError($('sn-status'), e); });
    }

    function number(id) { return parseInt($(id).value, 10); }

    $('sn-on').onclick = function () {
        var button = this, on = data && data.subscribed && data.status !== 'off';
        UA.busy(button, true);
        (on ? api('save', {settings: {email: $('sn-email').value}}) : api('subscribe', {email: $('sn-email').value}))
            .then(function (d) { data = d.result; render(); $('sn-note').textContent = 'Saved.'; })
            .catch(function (e) { $('sn-note').textContent = e.message; })
            .then(function () { UA.busy(button, false); });
    };
    $('sn-test').onclick = function () {
        var button = this;
        UA.busy(button, true);
        api('test').then(function (d) { $('sn-note').textContent = 'Test e-mail sent to ' + d.result.email + '.'; load(); })
            .catch(function (e) { $('sn-note').textContent = e.message; })
            .then(function () { UA.busy(button, false); });
    };
    $('sn-off').onclick = function () {
        if (!window.confirm('Stop all update e-mails for ' + site + ' and remove its uptime monitor?')) { return; }
        api('unsubscribe').then(function (d) { data = d.result; render(); $('sn-note').textContent = 'Unsubscribed.'; })
            .catch(function (e) { $('sn-note').textContent = e.message; });
    };
    $('sn-save').onclick = function () {
        var settings = {events: {}, down_minutes: number('sn-down'), attack: {}, resources: {}};
        Array.prototype.forEach.call(root.querySelectorAll('[data-event]'), function (el) { settings.events[el.dataset.event] = el.checked; });
        ATTACK.forEach(function (k) { settings.attack[k] = number('sn-at-' + k); });
        RESOURCES.forEach(function (k) { settings.resources[k] = number('sn-rs-' + k); });
        api('save', {settings: settings}).then(function (d) { data = d.result; render(); $('sn-save-note').textContent = 'Saved.'; })
            .catch(function (e) { $('sn-save-note').textContent = e.message; });
    };
    load();
})();
