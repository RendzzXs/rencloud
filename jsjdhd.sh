
#!/bin/bash
set -Eeuo pipefail

PANEL="/var/www/pterodactyl"
ID_ADMIN=1
ID_LIMITED=2
STAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP="$PANEL/.backup_renclouds_v5_$STAMP"

GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

ok(){ echo -e "${GREEN}[OK]${NC} $1"; }
info(){ echo -e "${CYAN}[INFO]${NC} $1"; }
fail(){ echo -e "${RED}[STOP]${NC} $1"; exit 1; }

[[ $EUID -eq 0 ]] || fail "Jalankan sebagai root."
[[ -f "$PANEL/artisan" ]] || fail "Panel tidak ditemukan."

cd "$PANEL"

API="app/Http/Controllers/Api/Client/Servers/ServerController.php"
ADMIN="app/Http/Middleware/AdminAuthenticate.php"
SERVER_LIST="app/Http/Controllers/Admin/Servers/ServerController.php"
SERVER_CREATE="app/Http/Controllers/Admin/Servers/CreateServerController.php"
USER_CONTROLLER="app/Http/Controllers/Admin/UserController.php"

for f in "$API" "$ADMIN" "$SERVER_LIST" "$SERVER_CREATE" "$USER_CONTROLLER"; do
    [[ -f "$f" ]] || fail "File tidak ditemukan: $f"
done

mkdir -p "$BACKUP"

info "Membuat backup..."

for f in "$API" "$ADMIN" "$SERVER_LIST" "$SERVER_CREATE" "$USER_CONTROLLER"; do
    mkdir -p "$BACKUP/$(dirname "$f")"
    cp -a "$f" "$BACKUP/$f"
done

ROLLBACK=1
restore() {
    if [[ "$ROLLBACK" == "1" ]]; then
        echo "Mengembalikan file dari backup..."
        for f in "$API" "$ADMIN" "$SERVER_LIST" "$SERVER_CREATE" "$USER_CONTROLLER"; do
            [[ -f "$BACKUP/$f" ]] && cp -a "$BACKUP/$f" "$f"
        done
    fi
}
trap restore ERR

info "Memeriksa akun ID 2..."

php artisan tinker --execute='
$u = \Pterodactyl\Models\User::find(2);
if (!$u) { throw new \RuntimeException("User ID 2 tidak ditemukan"); }
echo "Username: ".$u->username.PHP_EOL;
echo "Root admin: ".($u->root_admin ? "YES" : "NO").PHP_EOL;
if (!$u->root_admin) {
    throw new \RuntimeException("ID 2 belum memiliki root_admin. Tidak ada perubahan hak akses otomatis.");
}
'

info "Memasang middleware pembatas akses..."

cat > "$ADMIN" <<'PHP'
<?php

namespace Pterodactyl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

class AdminAuthenticate
{
    public function handle(Request $request, Closure $next): mixed
    {
        $user = $request->user();

        if (!$user) {
            throw new AccessDeniedHttpException();
        }

        $id = (int) $user->id;

        if ($id === 1) {
            return $next($request);
        }

        if ($id !== 2 || !$user->root_admin) {
            throw new AccessDeniedHttpException();
        }

        $path = trim($request->path(), '/');
        $method = strtoupper($request->method());

        // Dashboard.
        if ($path === 'admin' && in_array($method, ['GET', 'HEAD'], true)) {
            return $next($request);
        }

        // API key management.
        if ($path === 'admin/api' && in_array($method, ['GET', 'HEAD'], true)) {
            return $next($request);
        }

        if ($path === 'admin/api/new' &&
            in_array($method, ['GET', 'HEAD', 'POST'], true)) {
            return $next($request);
        }

        if (preg_match('#^admin/api/revoke/[A-Za-z0-9_-]+$#', $path)
            && $method === 'DELETE') {
            return $next($request);
        }

        // User list: controller will scope it to ID 2.
        if ($path === 'admin/users' &&
            in_array($method, ['GET', 'HEAD'], true)) {
            return $next($request);
        }

        // Create normal users.
        if ($path === 'admin/users/new' &&
            in_array($method, ['GET', 'HEAD', 'POST'], true)) {
            return $next($request);
        }

        // Own user profile only.
        if (preg_match('#^admin/users/view/([0-9]+)$#', $path, $m)
            && (int) $m[1] === 2
            && in_array($method, ['GET', 'HEAD'], true)) {
            return $next($request);
        }

        // Own server list.
        if ($path === 'admin/servers' &&
            in_array($method, ['GET', 'HEAD'], true)) {
            return $next($request);
        }

        // Create server.
        if ($path === 'admin/servers/new' &&
            in_array($method, ['GET', 'HEAD', 'POST'], true)) {
            return $next($request);
        }

        // Read-only own server pages.
        if (preg_match(
            '#^admin/servers/view/([0-9]+)(?:/(details|build|startup|database|mounts|manage|delete))?$#',
            $path,
            $m
        )) {
            if (!in_array($method, ['GET', 'HEAD'], true)) {
                throw new AccessDeniedHttpException();
            }

            $owns = Server::query()
                ->where('id', (int) $m[1])
                ->where('owner_id', $id)
                ->exists();

            if (!$owns) {
                throw new AccessDeniedHttpException();
            }

            return $next($request);
        }

        throw new AccessDeniedHttpException(
            'RenClouds Protection: limited administrator access.'
        );
    }
}
PHP

info "Memasang filter daftar server..."

python3 - <<'PY'
from pathlib import Path

p = Path("app/Http/Controllers/Admin/Servers/ServerController.php")
s = p.read_text()

old = "QueryBuilder::for(Server::query()->with('node', 'user', 'allocation'))"

new = """QueryBuilder::for(
            Server::query()
                ->when((int) auth()->id() !== 1, fn ($q) => $q->where('owner_id', auth()->id()))
                ->with('node', 'user', 'allocation')
        )"""

if old not in s:
    raise SystemExit("Server list pattern tidak cocok.")

p.write_text(s.replace(old, new, 1))
PY

info "Memastikan server baru milik pembuat..."

python3 - <<'PY'
from pathlib import Path

p = Path("app/Http/Controllers/Admin/Servers/CreateServerController.php")
s = p.read_text()

old = "$data = $request->except(['_token']);"
new = """$data = $request->except(['_token']);

        if ((int) $request->user()->id !== 1) {
            $data['owner_id'] = (int) $request->user()->id;
        }"""

if old not in s:
    raise SystemExit("Create server pattern tidak cocok.")

p.write_text(s.replace(old, new, 1))
PY

info "Membatasi daftar dan pengelolaan user..."

python3 - <<'PY'
from pathlib import Path
import re

p = Path("app/Http/Controllers/Admin/UserController.php")
s = p.read_text()

# Scope all User::query() calls to the current user for non-ID-1.
if "User::query()" not in s:
    raise SystemExit("User::query() tidak ditemukan; controller perlu diperiksa.")

s = s.replace(
    "User::query()",
    "User::query()->when((int) auth()->id() !== 1, fn ($q) => $q->whereKey(auth()->id()))"
)

def inject_guard(source, method, code):
    pattern = re.compile(r'public\s+function\s+' + re.escape(method) + r'\s*\(')
    match = pattern.search(source)

    if not match:
        raise SystemExit(f"Method {method} tidak ditemukan.")

    brace = source.find("{", match.end())
    if brace < 0:
        raise SystemExit(f"Body method {method} tidak ditemukan.")

    return source[:brace + 1] + "\n" + code + "\n" + source[brace + 1:]

# Own profile only.
s = inject_guard(
    s,
    "view",
    """if ((int) auth()->id() !== 1 && (int) $user->id !== (int) auth()->id()) {
            abort(403, 'RenClouds: tidak boleh melihat akun pengguna lain.');
        }"""
)

# Cannot delete another user's account; ID 2 cannot delete accounts.
s = inject_guard(
    s,
    "delete",
    """if ((int) auth()->id() !== 1) {
            abort(403, 'RenClouds: akses penghapusan user hanya untuk ID 1.');
        }"""
)

# ID 2 can only update their own account.
s = inject_guard(
    s,
    "update",
    """if ((int) auth()->id() !== 1 && (int) $user->id !== (int) auth()->id()) {
            abort(403, 'RenClouds: tidak boleh mengubah akun pengguna lain.');
        }"""
)

# Ensure newly-created accounts cannot be administrators.
s = inject_guard(
    s,
    "store",
    """if ((int) auth()->id() !== 1) {
            $request->merge(['root_admin' => false]);
        }"""
)

p.write_text(s)
PY

info "Menambahkan proteksi anti-intip Client API..."

python3 - <<'PY'
from pathlib import Path
import re

p = Path("app/Http/Controllers/Api/Client/Servers/ServerController.php")
s = p.read_text()

pattern = re.compile(
    r'public\s+function\s+index\s*\(\s*GetServerRequest\s+\$request\s*,\s*Server\s+\$server\s*\)\s*:\s*array\s*\{'
)

m = pattern.search(s)

if not m:
    raise SystemExit("Signature API index tidak cocok. Controller tidak diubah.")

if "RenClouds Anti Intip" in s:
    print("Anti-intip sudah terpasang.")
else:
    guard = """
        // RenClouds Anti Intip: ID 1 or the server owner only.
        if ((int) $request->user()->id !== 1 &&
            (int) $server->owner_id !== (int) $request->user()->id) {
            abort(403, 'RenClouds Protection: akses server ditolak.');
        }

"""
    s = s[:m.end()] + guard + s[m.end():]

p.write_text(s)
PY

info "Memeriksa sintaks PHP..."

for f in "$API" "$ADMIN" "$SERVER_LIST" "$SERVER_CREATE" "$USER_CONTROLLER"; do
    php -l "$f"
done

info "Membersihkan cache..."

php artisan optimize:clear

ROLLBACK=0
trap - ERR

echo ""
echo "=========================================="
echo " RENCLOUDS PROTECTION V5"
echo "=========================================="
echo "ID 1 : Full access"
echo "ID 2 : Own server only"
echo "ID 2 : Create server"
echo "ID 2 : Own user list only"
echo "ID 2 : Create normal user"
echo "ID 2 : Cannot edit/delete other users"
echo "API  : Anti-intip enabled"
echo "Backup: $BACKUP"
echo "=========================================="
echo "Selesai. Tes panel sebelum digunakan."
