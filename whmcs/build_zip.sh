#!/bin/bash
# Build the IndiansCloud WHMCS module zip from modules/servers/indianscloud/.
# Output: whmcs/indianscloud-whmcs-module.zip, and the copy the panel's Help centre offers for download
# (baseTemplate/static/baseTemplate/downloads/). Unzipped in a WHMCS folder it creates
# modules/servers/indianscloud/. The archive is reproducible: fixed file dates and order.
# Usage: bash whmcs/build_zip.sh [repo-or-install-root] [extra-output.zip]
set -eu
ROOT=${1:-$(cd "$(dirname "$0")/.." && pwd)}
EXTRA=${2:-}
PY=$(command -v python3 || echo /usr/local/CyberCP/bin/python)
"$PY" - "$ROOT" "$EXTRA" <<'PYEOF'
import io, os, sys, zipfile
root, extra = sys.argv[1], sys.argv[2]
src = os.path.join(root, 'whmcs', 'modules', 'servers', 'indianscloud')
files = ('indianscloud.php', 'templates/overview.tpl', 'README.md')
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
    for name in files:
        info = zipfile.ZipInfo('modules/servers/indianscloud/' + name, date_time=(2026, 12, 18, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(os.path.join(src, name), 'rb') as handle:
            z.writestr(info, handle.read())
data = buf.getvalue()
targets = [os.path.join(root, 'whmcs', 'indianscloud-whmcs-module.zip'),
           os.path.join(root, 'baseTemplate', 'static', 'baseTemplate', 'downloads', 'indianscloud-whmcs-module.zip')]
if extra:
    targets.append(extra)
for path in targets:
    try:
        with open(path, 'rb') as handle:
            if handle.read() == data:
                continue
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + '.tmp', 'wb') as handle:
        handle.write(data)
    os.chmod(path + '.tmp', 0o644)
    os.replace(path + '.tmp', path)
    print('wrote', path)
PYEOF
