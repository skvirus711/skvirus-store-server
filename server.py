#!/usr/bin/env python3
"""
SKVirus Store v2 - backend server (Flask + SQLite).

Catalog is synced from the F-Droid index-v2.json (5k+ open-source apps).
Auth/admin contracts are unchanged from the v0.1 server:
  - POST /api/signup {name,email,phone,pin} -> 201 {user}
  - POST /api/login  {identifier|id|email|phone, pin} -> {user}; banned -> 403
  - POST /api/auth/google {id_token} -> {user}; verifies the Google ID token
    (audience = the GitHub Pages web store's OAuth client), find-or-create
    by email; banned -> 403. CORS is enabled for https://skvirus711.github.io
    (and localhost) for the cross-origin web store.
  - Admin endpoints need header: X-Admin-Secret: <secret>
    (env SKVIRUS_ADMIN_SECRET, else generated into admin_secret.txt)

Run:
    pip install -r requirements.txt
    python3 server.py                 # dev server on $PORT (default 5000)
    python3 server.py --sync          # one-shot catalog sync, then exit
    gunicorn -b 0.0.0.0:$PORT server:app

Env:
    PORT                  listen port (dev server)
    SKVIRUS_DB            SQLite path (default: skvirus.db next to this file)
    SKVIRUS_ADMIN_SECRET  admin secret (else admin_secret.txt)
    SKVIRUS_INDEX_FILE    sync from this local index-v2.json instead of downloading
    SKVIRUS_INDEX_URL     default https://f-droid.org/repo/index-v2.json
    SKVIRUS_SYNC_HOURS    background sync interval in hours (default 24)
    SKVIRUS_DISABLE_BG_SYNC=1  disable the background sync thread

Custom apps: rows in `apps` with is_custom=1, exposed as "custom": true.
For a custom app added with a direct APK link, the full URL is stored in the
extra `apk_url` column (catalog rows leave it empty and build the URL from
apk_name). Screenshots are stored in an extra `screenshots` JSON column.
Icon fallback: an SVG letter-avatar (first letter of the app name on a
coloured background) - chosen over a hand-rolled PNG because it needs no PIL.
"""
import hashlib
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
from datetime import date

from flask import Flask, Response, g, jsonify, request, send_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SKVIRUS_DB", os.path.join(BASE_DIR, "skvirus.db"))
SECRET_PATH = os.path.join(BASE_DIR, "admin_secret.txt")
SEED_PATH = os.path.join(BASE_DIR, "apps_seed.json")
ICON_CACHE = os.path.join(BASE_DIR, "icon_cache")
PORT = int(os.environ.get("PORT", "5000"))
FDROID_REPO = "https://f-droid.org/repo"
INDEX_URL = os.environ.get("SKVIRUS_INDEX_URL", FDROID_REPO + "/index-v2.json")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Web store (GitHub Pages) support: CORS + Google sign-in
# The static web store is served from https://skvirus711.github.io while this
# API lives on Render, so API responses need CORS headers for that origin
# (plus localhost for local testing of the site).
# ---------------------------------------------------------------------------
GOOGLE_CLIENT_ID = ("1016173448306-qgfirsscvmaqkt2h1glggr43dthespc3"
                    ".apps.googleusercontent.com")
ALLOWED_ORIGINS = {"https://skvirus711.github.io"}


def _cors_origin(origin):
    if not origin:
        return None
    if origin in ALLOWED_ORIGINS:
        return origin
    if origin.startswith("http://localhost") or \
            origin.startswith("http://127.0.0.1"):
        return origin
    return None


@app.after_request
def add_cors_headers(resp):
    origin = _cors_origin(request.headers.get("Origin", ""))
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Methods"] = \
            "GET, POST, DELETE, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = \
            "Content-Type, X-Admin-Secret"
        resp.headers["Access-Control-Max-Age"] = "86400"
    return resp


@app.before_request
def handle_preflight():
    # Short-circuit CORS preflight so it succeeds even for routes Flask
    # would otherwise answer with its automatic OPTIONS response.
    if request.method == "OPTIONS" and \
            _cors_origin(request.headers.get("Origin", "")):
        return Response(status=204)
    return None

# Curated well-known packages used for /api/home featured and for the
# sort=popular heuristic. NOTE: the F-Droid index has NO download counts,
# so "popular" is only an approximation: curated packages first (in this
# order), everything else by last_updated desc. Documented heuristic.
POPULAR = [
    "org.videolan.vlc", "com.termux", "org.schabi.newpipe",
    "org.mozilla.fennec_fdroid", "org.fdroid.fdroid", "de.danoeh.antennapod",
    "org.kde.kdeconnect_tp", "com.beemdevelopment.aegis", "app.organicmaps",
    "org.kiwix.kiwixmobile", "me.zhanghai.android.files", "net.gsantner.markor",
    "com.shatteredpixel.shatteredpixeldungeon", "io.anuke.mindustry",
    "org.supertuxkart.stk", "org.telegram.messenger", "com.fsck.k9",
    "org.thoughtcrime.securesms", "com.nextcloud.client", "org.libreoffice.impressremote",
]
FEATURED = [
    "org.videolan.vlc", "com.termux", "org.schabi.newpipe",
    "de.danoeh.antennapod", "org.kde.kdeconnect_tp",
    "com.shatteredpixel.shatteredpixeldungeon", "org.fdroid.fdroid",
    "app.organicmaps", "com.beemdevelopment.aegis", "io.anuke.mindustry",
]


# ---------------------------------------------------------------------------
# Admin secret (same behaviour as v0.1)
# ---------------------------------------------------------------------------
def load_admin_secret():
    env_secret = os.environ.get("SKVIRUS_ADMIN_SECRET", "").strip()
    if env_secret:
        return env_secret
    if os.path.exists(SECRET_PATH):
        saved = open(SECRET_PATH).read().strip()
        if saved:
            return saved
    new_secret = secrets.token_urlsafe(18)
    with open(SECRET_PATH, "w") as fh:
        fh.write(new_secret)
    print("NEW ADMIN SECRET GENERATED - saved to admin_secret.txt:", new_secret)
    return new_secret


ADMIN_SECRET = load_admin_secret()


def require_admin():
    return secrets.compare_digest(
        request.headers.get("X-Admin-Secret", ""), ADMIN_SECRET)


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def connect():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)) or ".", exist_ok=True)
    os.makedirs(ICON_CACHE, exist_ok=True)
    db = connect()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        email TEXT DEFAULT '', phone TEXT DEFAULT '', pin_hash TEXT NOT NULL,
        salt TEXT NOT NULL, status TEXT DEFAULT 'active',
        note TEXT DEFAULT '', added TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS apps (
        package TEXT PRIMARY KEY, name TEXT DEFAULT '', summary TEXT DEFAULT '',
        description TEXT DEFAULT '', categories TEXT DEFAULT '[]',
        icon TEXT DEFAULT '', version_name TEXT DEFAULT '',
        version_code INTEGER DEFAULT 0, apk_name TEXT DEFAULT '',
        sha256 TEXT DEFAULT '', size INTEGER DEFAULT 0,
        min_sdk INTEGER DEFAULT 0, abis TEXT DEFAULT '[]',
        last_updated INTEGER DEFAULT 0, added INTEGER DEFAULT 0,
        license TEXT DEFAULT '', source_code TEXT DEFAULT '',
        website TEXT DEFAULT '', is_custom INTEGER DEFAULT 0,
        screenshots TEXT DEFAULT '[]', apk_url TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS versions (
        package TEXT, version_code INTEGER, version_name TEXT DEFAULT '',
        apk_name TEXT DEFAULT '', sha256 TEXT DEFAULT '',
        size INTEGER DEFAULT 0, min_sdk INTEGER DEFAULT 0,
        abis TEXT DEFAULT '[]', added INTEGER DEFAULT 0,
        PRIMARY KEY (package, version_code, apk_name));
    CREATE TABLE IF NOT EXISTS sync_state (
        key TEXT PRIMARY KEY, value TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_apps_name ON apps(name);
    CREATE INDEX IF NOT EXISTS idx_apps_updated ON apps(last_updated);
    CREATE INDEX IF NOT EXISTS idx_apps_added ON apps(added);
    CREATE INDEX IF NOT EXISTS idx_versions_pkg ON versions(package);
    """)
    db.commit()
    # Seed fallback: if catalog is empty, load bundled seed as custom rows so
    # /api/apps still returns something before the first sync.
    if db.execute("SELECT COUNT(*) FROM apps").fetchone()[0] == 0 \
            and os.path.exists(SEED_PATH):
        try:
            seed = json.load(open(SEED_PATH, encoding="utf-8"))
            for a in seed:
                db.execute(
                    "INSERT OR IGNORE INTO apps (package,name,summary,description,"
                    "categories,version_name,version_code,is_custom) "
                    "VALUES (?,?,?,?,?, '',0,1)",
                    (a.get("package", ""), a.get("name", ""),
                     a.get("summary", ""), a.get("summary", ""),
                     json.dumps(a.get("categories", []))))
            db.commit()
        except Exception as exc:  # seed is best-effort
            print("seed load failed:", exc)
    db.close()


def hash_pin(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 60_000).hex()


def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"],
            "phone": row["phone"], "status": row["status"],
            "note": row["note"], "added": row["added"]}


def find_user(db, identifier):
    identifier = (identifier or "").strip().lower()
    if not identifier:
        return None
    return db.execute(
        "SELECT * FROM users WHERE lower(email)=? OR phone=?",
        (identifier, identifier)).fetchone()


# ---------------------------------------------------------------------------
# F-Droid sync
# ---------------------------------------------------------------------------
_sync_lock = threading.Lock()
_sync_status = {"status": "idle", "last_sync": None, "apps": 0,
                "versions": 0, "error": "", "started": None}


def _localized(v):
    if isinstance(v, dict):
        for loc in ("en-US", "en", "en-GB"):
            if v.get(loc):
                return v[loc]
        for val in v.values():
            if val:
                return val
        return ""
    return v or ""


def _icon_path(meta):
    icon = meta.get("icon") or {}
    if isinstance(icon, dict):
        loc = icon.get("en-US") or next(iter(icon.values()), None)
        if isinstance(loc, dict):
            return loc.get("name", "") or ""
    return ""


def _screenshot_urls(meta):
    shots = meta.get("screenshots") or {}
    urls = []

    def add(items):
        for it in items or []:
            if isinstance(it, dict) and it.get("name"):
                urls.append(FDROID_REPO + it["name"])

    if isinstance(shots, dict):
        for by_locale in shots.values():          # {phone: {en-US: [...]}}
            if isinstance(by_locale, dict):
                add(by_locale.get("en-US") or
                    next(iter(by_locale.values()), []))
            elif isinstance(by_locale, list):       # {en-US: [...]}
                add(by_locale)
    return urls[:24]


def _parse_and_upsert(stream):
    """Stream-parse index-v2.json from a binary file object. Returns (apps, versions)."""
    try:
        import ijson
        items = ijson.kvitems(stream, "packages")
        streaming = True
    except ImportError:
        streaming = False
        data = json.load(stream)
        items = iter(data.get("packages", {}).items())
    db = connect()
    db.execute("PRAGMA journal_mode=WAL")
    n_apps = n_versions = 0
    batch = 0
    for pkg, entry in items:
        meta = entry.get("metadata") or {}
        versions = entry.get("versions") or {}
        vrows = []
        latest = None
        for sha, v in versions.items():
            man = v.get("manifest") or {}
            f = v.get("file") or {}
            vc = man.get("versionCode") or 0
            sdk = (man.get("usesSdk") or {}).get("minSdkVersion") or 0
            abis = man.get("nativecode") or []
            vrows.append((pkg, vc, man.get("versionName", "") or "",
                          f.get("name", "") or "", f.get("sha256", sha) or "",
                          f.get("size", 0) or 0, sdk, json.dumps(abis),
                          v.get("added", 0) or 0))
            if latest is None or vc > latest[1]:
                latest = vrows[-1]
        for r in vrows:
            db.execute("INSERT OR REPLACE INTO versions VALUES (?,?,?,?,?,?,?,?,?)", r)
        n_versions += len(vrows)
        if latest is None:
            continue
        db.execute(
            "INSERT INTO apps (package,name,summary,description,categories,icon,"
            "version_name,version_code,apk_name,sha256,size,min_sdk,abis,"
            "last_updated,added,license,source_code,website,is_custom,screenshots,apk_url) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,'') "
            "ON CONFLICT(package) DO UPDATE SET name=excluded.name,"
            "summary=excluded.summary,description=excluded.description,"
            "categories=excluded.categories,icon=excluded.icon,"
            "version_name=excluded.version_name,version_code=excluded.version_code,"
            "apk_name=excluded.apk_name,sha256=excluded.sha256,size=excluded.size,"
            "min_sdk=excluded.min_sdk,abis=excluded.abis,"
            "last_updated=excluded.last_updated,added=excluded.added,"
            "is_custom=CASE WHEN apps.version_code=0 THEN 0 ELSE apps.is_custom END,"
            "license=excluded.license,source_code=excluded.source_code,"
            "website=excluded.website,screenshots=excluded.screenshots "
            "WHERE apps.apk_url=''",
            (pkg, _localized(meta.get("name")), _localized(meta.get("summary")),
             _localized(meta.get("description")),
             json.dumps(meta.get("categories") or []), _icon_path(meta),
             latest[2], latest[1], latest[3], latest[4], latest[5], latest[6],
             latest[7], meta.get("lastUpdated", 0) or 0,
             meta.get("added", 0) or 0, meta.get("license", "") or "",
             meta.get("sourceCode", "") or "", meta.get("webSite", "") or "",
             json.dumps(_screenshot_urls(meta))))
        n_apps += 1
        batch += 1
        if batch >= 500:
            db.commit()
            batch = 0
    db.commit()
    db.execute("INSERT OR REPLACE INTO sync_state VALUES ('last_sync', ?)",
               (str(int(time.time())),))
    db.execute("INSERT OR REPLACE INTO sync_state VALUES ('apps_count', ?)", (str(n_apps),))
    db.commit()
    db.close()
    return n_apps, n_versions


def run_sync():
    if not _sync_lock.acquire(blocking=False):
        return dict(_sync_status, status="already_running")
    _sync_status.update(status="running", started=int(time.time()), error="")
    try:
        local = os.environ.get("SKVIRUS_INDEX_FILE", "").strip()
        if local and os.path.exists(local):
            with open(local, "rb") as fh:
                n_apps, n_versions = _parse_and_upsert(fh)
        else:
            import requests
            tmp = os.path.join(BASE_DIR, ".index-v2.json.tmp")
            with requests.get(INDEX_URL, stream=True, timeout=120) as r:
                r.raise_for_status()
                with open(tmp, "wb") as out:
                    for chunk in r.iter_content(1 << 20):
                        out.write(chunk)
            with open(tmp, "rb") as fh:
                n_apps, n_versions = _parse_and_upsert(fh)
            os.remove(tmp)
        _sync_status.update(status="ok", last_sync=int(time.time()),
                            apps=n_apps, versions=n_versions)
    except Exception as exc:
        _sync_status.update(status="error", error=str(exc))
        print("sync failed:", exc)
    finally:
        _sync_lock.release()
    return dict(_sync_status)


def sync_status():
    st = dict(_sync_status)
    try:
        db = connect()
        row = db.execute("SELECT value FROM sync_state WHERE key='last_sync'").fetchone()
        cnt = db.execute("SELECT COUNT(*) FROM apps").fetchone()[0]
        vcnt = db.execute("SELECT COUNT(*) FROM versions").fetchone()[0]
        db.close()
        if row and st["last_sync"] is None:
            st["last_sync"] = int(row[0])
        if st["status"] == "idle" and row:
            st["status"] = "ok"
        st.setdefault("apps_in_db", cnt)
        st["apps_in_db"] = cnt
        st["versions_in_db"] = vcnt
    except Exception:
        pass
    return st


def _bg_sync_loop():
    # Guard against double-run under multiple gunicorn workers: only the
    # worker that wins the file lock runs periodic syncs.
    try:
        import fcntl
        lock_fh = open(os.path.join(BASE_DIR, ".sync.lock"), "w")
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        return
    hours = float(os.environ.get("SKVIRUS_SYNC_HOURS", "24") or 24)
    while True:
        st = sync_status()
        last = st.get("last_sync") or 0
        if time.time() - last >= hours * 3600:
            run_sync()
        time.sleep(3600)


# ---------------------------------------------------------------------------
# App serialisation / catalog API
# ---------------------------------------------------------------------------
def app_item(row):
    return {
        "package": row["package"], "name": row["name"],
        "summary": row["summary"], "icon_url": "/api/icon/" + row["package"],
        "version_name": row["version_name"], "version_code": row["version_code"],
        "size": row["size"], "min_sdk": row["min_sdk"],
        "last_updated": row["last_updated"], "added": row["added"],
        "categories": json.loads(row["categories"] or "[]"),
        "custom": bool(row["is_custom"]),
    }


def _list_apps(db, q="", category="", sort="updated", page=1, limit=30):
    limit = max(1, min(limit, 100))
    page = max(1, page)
    where, params = [], []
    if q:
        where.append("(lower(name) LIKE ? OR lower(package) LIKE ? OR lower(summary) LIKE ?)")
        like = "%" + q.lower() + "%"
        params += [like, like, like]
    if category:
        where.append("categories LIKE ?")
        params.append('%"' + category.replace('"', "") + '"%')
    wsql = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.execute("SELECT COUNT(*) FROM apps" + wsql, params).fetchone()[0]
    if sort == "popular":
        # Heuristic (no download counts in F-Droid index): curated POPULAR
        # packages first in list order, then most recently updated.
        rows = db.execute("SELECT * FROM apps" + wsql, params).fetchall()
        rank = {p: i for i, p in enumerate(POPULAR)}
        rows.sort(key=lambda r: (rank.get(r["package"], 9999), -(r["last_updated"] or 0)))
        rows = rows[(page - 1) * limit: page * limit]
    else:
        order = {"new": "added DESC", "updated": "last_updated DESC",
                 "name": "name COLLATE NOCASE ASC"}.get(sort, "last_updated DESC")
        rows = db.execute("SELECT * FROM apps" + wsql + " ORDER BY " + order +
                          " LIMIT ? OFFSET ?", params + [limit, (page - 1) * limit]).fetchall()
    return total, [app_item(r) for r in rows]


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "SKVirus Store server v2"})


@app.get("/api/apps")
def apps_list():
    total, items = _list_apps(
        get_db(), q=request.args.get("q", "").strip(),
        category=request.args.get("category", "").strip(),
        sort=request.args.get("sort", "updated"),
        page=request.args.get("page", 1, type=int),
        limit=request.args.get("limit", 30, type=int))
    return jsonify({"total": total, "page": request.args.get("page", 1, type=int),
                    "limit": request.args.get("limit", 30, type=int), "apps": items})


@app.get("/api/apps/<path:package>")
def app_detail(package):
    db = get_db()
    row = db.execute("SELECT * FROM apps WHERE package=?", (package,)).fetchone()
    if row is None:
        return jsonify({"error": "not_found"}), 404
    item = app_item(row)
    item.update({
        "description": row["description"], "license": row["license"],
        "source_code": row["source_code"], "website": row["website"],
        "icon": row["icon"],
        "screenshots": json.loads(row["screenshots"] or "[]"),
        "apk_url": row["apk_url"] or (FDROID_REPO + row["apk_name"] if row["apk_name"] else ""),
    })
    vrows = db.execute("SELECT * FROM versions WHERE package=? ORDER BY version_code DESC",
                       (package,)).fetchall()
    item["versions"] = [{
        "version_name": v["version_name"], "version_code": v["version_code"],
        "apk_name": v["apk_name"], "apk_url": FDROID_REPO + v["apk_name"],
        "sha256": v["sha256"], "size": v["size"], "min_sdk": v["min_sdk"],
        "abis": json.loads(v["abis"] or "[]"), "added": v["added"],
    } for v in vrows]
    return jsonify(item)


@app.get("/api/categories")
def categories():
    counts = {}
    for r in get_db().execute("SELECT categories FROM apps"):
        for c in json.loads(r[0] or "[]"):
            counts[c] = counts.get(c, 0) + 1
    return jsonify([{"name": k, "count": v}
                    for k, v in sorted(counts.items(), key=lambda kv: -kv[1])])


@app.get("/api/home")
def home():
    db = get_db()
    featured = []
    for pkg in FEATURED:
        r = db.execute("SELECT * FROM apps WHERE package=?", (pkg,)).fetchone()
        if r:
            featured.append(app_item(r))
    _, updated = _list_apps(db, sort="updated", limit=10)
    _, new = _list_apps(db, sort="new", limit=10)
    cats = {}
    for cat in ("Internet", "Games", "Multimedia", "System", "Science & Education"):
        _, items = _list_apps(db, category=cat, sort="updated", limit=6)
        if items:
            cats[cat] = items
    # fall back to top real categories if the guesses above are sparse
    if len(cats) < 3:
        for c in categories().get_json()[:5]:
            if c["name"] not in cats:
                _, items = _list_apps(db, category=c["name"], sort="updated", limit=6)
                if items:
                    cats[c["name"]] = items
    return jsonify({"featured": featured, "recently_updated": updated,
                    "new_apps": new,
                    "categories": [{"name": k, "apps": v} for k, v in cats.items()]})


# ---------------------------------------------------------------------------
# Icon proxy / cache (SVG letter-avatar fallback - no PIL needed)
# ---------------------------------------------------------------------------
_AVATAR_COLORS = ["#6c5ce7", "#00b894", "#0984e3", "#e17055", "#d63031",
                  "#e84393", "#00cec9", "#fdcb6e", "#636e72", "#2d3436"]


@app.get("/api/icon/<path:package>")
def icon(package):
    safe = package.replace("/", "_")
    for ext in (".png", ".jpg", ".webp"):
        cached = os.path.join(ICON_CACHE, safe + ext)
        if os.path.exists(cached):
            resp = send_file(cached)
            resp.headers["Cache-Control"] = "public, max-age=604800"
            return resp
    db = get_db()
    row = db.execute("SELECT name, icon FROM apps WHERE package=?", (package,)).fetchone()
    name = row["name"] if row else package
    if row and row["icon"]:
        try:
            import requests
            r = requests.get(FDROID_REPO + row["icon"], timeout=15)
            if r.ok and r.content:
                ext = ".png" if ".png" in row["icon"] else ".jpg"
                path = os.path.join(ICON_CACHE, safe + ext)
                with open(path, "wb") as fh:
                    fh.write(r.content)
                resp = send_file(path)
                resp.headers["Cache-Control"] = "public, max-age=604800"
                return resp
        except Exception:
            pass
    letter = html.escape((name or "?").strip()[:1].upper() or "?")
    color = _AVATAR_COLORS[sum(package.encode()) % len(_AVATAR_COLORS)]
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96">'
           f'<rect width="96" height="96" rx="20" fill="{color}"/>'
           f'<text x="48" y="63" font-size="44" font-family="sans-serif" '
           f'fill="#ffffff" text-anchor="middle">{letter}</text></svg>')
    return Response(svg, mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})


# ---------------------------------------------------------------------------
# Auth API (v0.1 contracts, unchanged)
# ---------------------------------------------------------------------------
@app.post("/api/signup")
def signup():
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    phone = (data.get("phone") or "").strip()
    pin = (data.get("pin") or "").strip()
    if not name:
        return jsonify({"error": "name_required"}), 400
    if not email and not phone:
        return jsonify({"error": "email_or_phone_required"}), 400
    if len(pin) < 4:
        return jsonify({"error": "pin_too_short"}), 400
    db = get_db()
    if email and find_user(db, email):
        return jsonify({"error": "email_used"}), 409
    if phone and find_user(db, phone):
        return jsonify({"error": "phone_used"}), 409
    salt = secrets.token_hex(16)
    cur = db.execute(
        "INSERT INTO users (name,email,phone,pin_hash,salt,status,note,added) "
        "VALUES (?,?,?,?,?,'active','',?)",
        (name, email, phone, hash_pin(pin, salt), salt, date.today().isoformat()))
    db.commit()
    row = db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify({"ok": True, "user": public_user(row)}), 201


@app.post("/api/login")
def login():
    data = request.get_json(force=True, silent=True) or {}
    identifier = (data.get("identifier") or data.get("id") or data.get("email")
                  or data.get("phone") or "").strip()
    pin = (data.get("pin") or "").strip()
    db = get_db()
    row = find_user(db, identifier)
    if row is None or not secrets.compare_digest(row["pin_hash"], hash_pin(pin, row["salt"])):
        return jsonify({"error": "bad_credentials"}), 401
    if row["status"] == "banned":
        return jsonify({"error": "banned", "user": public_user(row)}), 403
    return jsonify({"ok": True, "user": public_user(row)})


@app.post("/api/auth/google")
def auth_google():
    """Sign in with a Google ID token (from the GitHub Pages web store).

    Verifies the token with Google's tokeninfo endpoint, checks the audience
    is our OAuth client and the email is verified, then finds-or-creates the
    user by email. Returns exactly the same shape as /api/login:
    {ok: true, user: {...}}; banned users get 403 like PIN login.
    Google accounts have no usable PIN: the row stores a hash of a random
    throwaway secret so PIN login can never match it.
    """
    data = request.get_json(force=True, silent=True) or {}
    id_token = (data.get("id_token") or "").strip()
    if not id_token:
        return jsonify({"error": "id_token_required"}), 400
    try:
        import requests
        r = requests.get("https://oauth2.googleapis.com/tokeninfo",
                         params={"id_token": id_token}, timeout=15)
        if r.status_code != 200:
            return jsonify({"error": "invalid_token"}), 401
        info = r.json()
    except Exception:
        return jsonify({"error": "verification_unavailable"}), 502
    if info.get("aud") != GOOGLE_CLIENT_ID:
        return jsonify({"error": "invalid_token"}), 401
    if info.get("email_verified") not in (True, "true"):
        return jsonify({"error": "email_not_verified"}), 401
    email = (info.get("email") or "").strip()
    if not email:
        return jsonify({"error": "invalid_token"}), 401
    name = (info.get("name") or email.split("@")[0]).strip() or email
    db = get_db()
    row = find_user(db, email)
    if row is None:
        salt = secrets.token_hex(16)
        cur = db.execute(
            "INSERT INTO users (name,email,phone,pin_hash,salt,status,note,added) "
            "VALUES (?,?,?,?,?,'active','google',?)",
            (name, email, "", hash_pin(secrets.token_urlsafe(32), salt),
             salt, date.today().isoformat()))
        db.commit()
        row = db.execute("SELECT * FROM users WHERE id=?",
                         (cur.lastrowid,)).fetchone()
    if row["status"] == "banned":
        return jsonify({"error": "banned", "user": public_user(row)}), 403
    return jsonify({"ok": True, "user": public_user(row)})


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------
@app.get("/api/admin/users")
def admin_users():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    rows = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return jsonify({"ok": True, "users": [public_user(r) for r in rows]})


def _admin_target_user(db, data):
    if data.get("id"):
        return db.execute("SELECT * FROM users WHERE id=?", (data["id"],)).fetchone()
    return find_user(db, data.get("identifier") or data.get("email")
                     or data.get("phone") or "")


def _set_status(status):
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    row = _admin_target_user(db, data)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    db.execute("UPDATE users SET status=? WHERE id=?", (status, row["id"]))
    db.commit()
    row = db.execute("SELECT * FROM users WHERE id=?", (row["id"],)).fetchone()
    return jsonify({"ok": True, "user": public_user(row)})


@app.post("/api/admin/ban")
def admin_ban():
    return _set_status("banned")


@app.post("/api/admin/unban")
def admin_unban():
    return _set_status("active")


@app.post("/api/admin/delete")
def admin_delete():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    row = _admin_target_user(db, data)
    if row is None:
        return jsonify({"error": "not_found"}), 404
    db.execute("DELETE FROM users WHERE id=?", (row["id"],))
    db.commit()
    return jsonify({"ok": True, "deleted_id": row["id"]})


@app.post("/api/admin/add")
def admin_add():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    phone = (data.get("phone") or "").strip()
    note = (data.get("note") or "").strip()
    pin = (data.get("pin") or "1234").strip() or "1234"
    if not name:
        return jsonify({"error": "name_required"}), 400
    db = get_db()
    if email and find_user(db, email):
        return jsonify({"error": "email_used"}), 409
    if phone and find_user(db, phone):
        return jsonify({"error": "phone_used"}), 409
    salt = secrets.token_hex(16)
    cur = db.execute(
        "INSERT INTO users (name,email,phone,pin_hash,salt,status,note,added) "
        "VALUES (?,?,?,?,?,'active',?,?)",
        (name, email, phone, hash_pin(pin, salt), salt, note, date.today().isoformat()))
    db.commit()
    row = db.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify({"ok": True, "user": public_user(row)}), 201


@app.post("/api/admin/apps")
def admin_add_app():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(force=True, silent=True) or {}
    package = (data.get("package") or "").strip()
    link = (data.get("link") or "").strip()
    db = get_db()
    # Case 1: an F-Droid package id (in `package`, or `link` that is not a URL)
    pkg_id = package or (link if link and not link.startswith("http") else "")
    if pkg_id:
        src = db.execute("SELECT * FROM apps WHERE package=?", (pkg_id,)).fetchone()
        if src is None:
            return jsonify({"error": "package_not_in_catalog"}), 404
        db.execute("UPDATE apps SET is_custom=1 WHERE package=?", (pkg_id,))
        db.commit()
        row = db.execute("SELECT * FROM apps WHERE package=?", (pkg_id,)).fetchone()
        return jsonify({"ok": True, "app": app_item(row)}), 201
    # Case 2: direct APK link -> custom row, full URL kept in apk_url column
    if link.startswith("http"):
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify({"error": "name_required_for_link"}), 400
        pkg = package or ("custom." + secrets.token_hex(4))
        cat = data.get("cat") or data.get("category") or "Tools"
        desc = data.get("desc") or data.get("summary") or ""
        db.execute(
            "INSERT OR REPLACE INTO apps (package,name,summary,description,"
            "categories,is_custom,apk_url,added,last_updated) "
            "VALUES (?,?,?,?,?,1,?,?,?)",
            (pkg, name, desc, desc, json.dumps([cat]), link,
             int(time.time() * 1000), int(time.time() * 1000)))
        db.commit()
        row = db.execute("SELECT * FROM apps WHERE package=?", (pkg,)).fetchone()
        return jsonify({"ok": True, "app": app_item(row)}), 201
    return jsonify({"error": "package_or_link_required"}), 400


@app.delete("/api/admin/apps/<path:package>")
def admin_delete_app(package):
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    db = get_db()
    row = db.execute("SELECT is_custom, apk_url FROM apps WHERE package=?",
                     (package,)).fetchone()
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if not row["is_custom"]:
        return jsonify({"error": "not_custom"}), 400
    if row["apk_url"]:
        # standalone custom app (direct APK link): remove the row entirely
        db.execute("DELETE FROM apps WHERE package=?", (package,))
        db.execute("DELETE FROM versions WHERE package=?", (package,))
    else:
        # catalog-backed custom app: just drop the SKVirus badge/flag so the
        # F-Droid catalog entry itself stays intact
        db.execute("UPDATE apps SET is_custom=0 WHERE package=?", (package,))
    db.commit()
    return jsonify({"ok": True, "deleted": package})


@app.post("/api/admin/refresh")
def admin_refresh():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    threading.Thread(target=run_sync, daemon=True).start()
    return jsonify({"ok": True, "started": True})


@app.get("/api/admin/sync-status")
def admin_sync_status():
    if not require_admin():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(sync_status())


init_db()

if os.environ.get("SKVIRUS_DISABLE_BG_SYNC") != "1":
    threading.Thread(target=_bg_sync_loop, daemon=True).start()

if __name__ == "__main__":
    if "--sync" in sys.argv:
        print("syncing...", flush=True)
        t0 = time.time()
        st = run_sync()
        print("sync done in %.1fs:" % (time.time() - t0), st)
        sys.exit(0 if st.get("status") == "ok" else 1)
    print("SKVirus Store v2 server on http://0.0.0.0:%d" % PORT)
    app.run(host="0.0.0.0", port=PORT)
