import os
import re
import uuid
import sqlite3
import hashlib
import datetime
import functools
import secrets
from flask import (Flask, request, redirect, url_for, send_file,
                   render_template_string, abort, session, flash, g, Response)
from werkzeug.security import generate_password_hash, check_password_hash

# ---------- 目录与配置 ----------
BASE_DIR  = os.path.dirname(os.path.abspath(__file__))
DATA_DIR  = os.path.join(BASE_DIR, "data")
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH   = os.path.join(DATA_DIR, "docs.db")
os.makedirs(FILES_DIR, exist_ok=True)

def _load_secret_key():
    key = os.environ.get("DOCS_SECRET_KEY")
    if key:
        return key
    key_file = os.path.join(DATA_DIR, ".secret_key")
    try:
        if os.path.exists(key_file):
            with open(key_file, "r", encoding="utf-8") as f:
                k = f.read().strip()
                if k:
                    return k
        k = secrets.token_hex(32)
        with open(key_file, "w", encoding="utf-8") as f:
            f.write(k)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return k
    except OSError:
        return secrets.token_hex(32)

app = Flask(__name__)
app.secret_key = _load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
)

# 预览白名单：只有这些 MIME 内联展示，其余一律强制下载，避免同源 XSS
INLINE_MIME = {
    "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp",
    "application/pdf", "text/plain",
}

# ORCID 标识（自动注入所有 HTML 页面底部）
ORCID_FOOTER = """
<div style="text-align:center;margin:30px 0 10px;font-size:13px;color:#94a3b8">
  <a id="cy-effective-orcid-url" class="underline"
     href="https://orcid.org/0009-0001-8555-8657"
     target="orcid.widget"
     rel="me noopener noreferrer"
     style="vertical-align: top;color:#64748b">
     <img src="https://orcid.org/sites/default/files/images/orcid_16x16.png"
          style="width: 1em; margin-inline-start: 0.5em"
          alt="ORCID iD icon"/>
      https://orcid.org/0009-0001-8555-8657
  </a>
</div>
"""

@app.after_request
def inject_orcid_footer(response):
    if response.mimetype == "text/html" and response.status_code == 200:
        try:
            data = response.get_data(as_text=True)
            if "</body>" in data and "cy-effective-orcid-url" not in data:
                data = data.replace("</body>", ORCID_FOOTER + "</body>")
                response.set_data(data)
        except Exception:
            pass
    return response

# ---------- 数据库 ----------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def log_action(conn, action_type, detail=""):
    if "user_id" in session:
        conn.execute(
            "INSERT INTO logs (user_id, username, action_type, detail, ip, created_at) VALUES (?,?,?,?,?,?)",
            (session["user_id"], session.get("username", "未知用户"), action_type, detail,
             request.remote_addr if request else "127.0.0.1",
             datetime.datetime.now().isoformat(timespec="seconds"))
        )

def init_db():
    conn = get_db()
    try:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            code         TEXT UNIQUE NOT NULL,
            title        TEXT NOT NULL,
            project      TEXT,
            tags         TEXT,
            orig_name    TEXT,
            storage_name TEXT NOT NULL,
            mime         TEXT,
            size         INTEGER,
            sha256       TEXT,
            created_at   TEXT NOT NULL
        )""")
        doc_cols = [r["name"] for r in conn.execute("PRAGMA table_info(documents)")]
        if "folder_id" not in doc_cols: conn.execute("ALTER TABLE documents ADD COLUMN folder_id INTEGER")
        if "is_deleted" not in doc_cols: conn.execute("ALTER TABLE documents ADD COLUMN is_deleted INTEGER DEFAULT 0")
        if "dev_code" not in doc_cols: conn.execute("ALTER TABLE documents ADD COLUMN dev_code TEXT")

        folder_info = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='folders'").fetchone()
        if folder_info and "UNIQUE" in folder_info["sql"].upper():
            conn.execute("ALTER TABLE folders RENAME TO folders_old")
            conn.execute("CREATE TABLE folders (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, parent_id INTEGER, created_at TEXT NOT NULL)")
            old_cols = [r["name"] for r in conn.execute("PRAGMA table_info(folders_old)")]
            if "parent_id" in old_cols:
                conn.execute("INSERT INTO folders (id, name, parent_id, created_at) SELECT id, name, parent_id, created_at FROM folders_old")
            else:
                conn.execute("INSERT INTO folders (id, name, parent_id, created_at) SELECT id, name, NULL, created_at FROM folders_old")
            conn.execute("DROP TABLE folders_old")
        else:
            conn.execute("CREATE TABLE IF NOT EXISTS folders (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, parent_id INTEGER, created_at TEXT NOT NULL)")
            folder_cols = [r["name"] for r in conn.execute("PRAGMA table_info(folders)")]
            if "parent_id" not in folder_cols: conn.execute("ALTER TABLE folders ADD COLUMN parent_id INTEGER")

        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_folder_name_parent ON folders(parent_id, name)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_code ON documents(code)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_folder ON documents(folder_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_parent ON folders(parent_id)")

        conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            username     TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role         TEXT NOT NULL DEFAULT 'user',
            can_view_devices INTEGER DEFAULT 1,
            can_view_trash INTEGER DEFAULT 1,
            allowed_folders TEXT,
            created_at   TEXT NOT NULL
        )""")
        user_cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
        if "can_view_devices" not in user_cols: conn.execute("ALTER TABLE users ADD COLUMN can_view_devices INTEGER DEFAULT 1")
        if "can_view_trash" not in user_cols: conn.execute("ALTER TABLE users ADD COLUMN can_view_trash INTEGER DEFAULT 1")
        if "allowed_folders" not in user_cols: conn.execute("ALTER TABLE users ADD COLUMN allowed_folders TEXT")

        conn.execute("""
        CREATE TABLE IF NOT EXISTS dev_folders (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            name       TEXT NOT NULL,
            parent_id  INTEGER,
            created_at TEXT NOT NULL
        )""")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dev_folder_name_parent ON dev_folders(parent_id, name)")

        conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            dev_code     TEXT UNIQUE,
            name         TEXT NOT NULL,
            model        TEXT,
            sn           TEXT,
            location     TEXT,
            project      TEXT,
            linked_docs  TEXT,
            created_at   TEXT NOT NULL
        )""")
        dev_cols = [r["name"] for r in conn.execute("PRAGMA table_info(devices)")]
        if "dev_code" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN dev_code TEXT")
            for r in conn.execute("SELECT id FROM devices WHERE dev_code IS NULL"):
                conn.execute("UPDATE devices SET dev_code = ? WHERE id = ?", (f"DEV-OLD-{r['id']}", r["id"]))
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dev_code ON devices(dev_code)")
        if "folder_id" not in dev_cols: conn.execute("ALTER TABLE devices ADD COLUMN folder_id INTEGER")

        conn.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      INTEGER,
            username     TEXT,
            action_type  TEXT,
            detail       TEXT,
            ip           TEXT,
            created_at   TEXT NOT NULL
        )""")

        if not conn.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
            default_pass = os.environ.get("DOCS_ADMIN_PASSWORD", "admin123")
            hashed_pw = generate_password_hash(default_pass)
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                ("admin", hashed_pw, "admin", datetime.datetime.now().isoformat(timespec="seconds"))
            )
            print("[系统初始化] 管理员账号已创建：admin / 请尽快登录修改密码")
        conn.commit()
    finally:
        conn.close()

init_db()

# ---------- 工具函数 ----------
def safe_filename(code):
    s = re.sub(r'[^0-9A-Za-z\u4e00-\u9fa5._-]', '_', code).strip('._')
    return (s[:80] or uuid.uuid4().hex[:8])

def safe_ext(filename):
    ext = os.path.splitext(filename)[1].lower()
    return ext if len(ext) <= 10 else ""

def safe_file_path(storage_name):
    base = os.path.realpath(FILES_DIR)
    p = os.path.realpath(os.path.join(base, storage_name or ""))
    if not (p == base or p.startswith(base + os.sep)):
        abort(403)
    return p

def get_breadcrumbs(conn, folder_id, is_dev=False):
    breadcrumbs = []
    curr = folder_id
    table = "dev_folders" if is_dev else "folders"
    while curr:
        row = conn.execute(f"SELECT id, name, parent_id FROM {table} WHERE id = ?", (curr,)).fetchone()
        if not row: break
        breadcrumbs.insert(0, dict(row))
        curr = row["parent_id"]
    return breadcrumbs

def get_folder_tree(conn, parent_id=None, depth=0, exclude_id=None, is_dev=False):
    table = "dev_folders" if is_dev else "folders"
    folders = conn.execute(f"SELECT id, name FROM {table} WHERE parent_id IS ? ORDER BY name", (parent_id,)).fetchall()
    tree = []
    for f in folders:
        if exclude_id and f["id"] == exclude_id: continue
        tree.append({"id": f["id"], "name": f["name"], "depth": depth})
        tree.extend(get_folder_tree(conn, f["id"], depth + 1, exclude_id, is_dev))
    return tree

def get_allowed_folder_ids(conn):
    """None = 不受限（管理员或 allowed_folders 留空）；否则返回允许的文件夹 ID 列表。"""
    if session.get("role") == "admin":
        return None
    user = conn.execute("SELECT allowed_folders FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not user or not (user["allowed_folders"] or "").strip():
        return None
    return [int(x.strip()) for x in user["allowed_folders"].split(",") if x.strip().isdigit()]

def can_access_folder(conn, fid):
    allowed = get_allowed_folder_ids(conn)
    if allowed is None:
        return True
    return fid is not None and fid in allowed

def can_access_doc(conn, code):
    row = conn.execute("SELECT folder_id FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
    if not row:
        return False
    return can_access_folder(conn, row["folder_id"])

def generate_auto_code(conn, tmpl, folder_name=""):
    now = datetime.datetime.now()
    code_base = tmpl.replace("{YYYY}", now.strftime("%Y")).replace("{MM}", now.strftime("%m")).replace("{DD}", now.strftime("%d"))
    code_base = code_base.replace("{YYYYMMDD}", now.strftime("%Y%m%d")).replace("{HHMMSS}", now.strftime("%H%M%S"))
    code_base = code_base.replace("{文件夹名}", folder_name or "根目录")
    match = re.search(r'\{(\d+)\}', code_base)
    if match:
        digits = len(match.group(1))
        prefix = code_base[:match.start()]
        rows = conn.execute("SELECT code FROM documents WHERE code LIKE ?", (prefix + '%',)).fetchall()
        max_num = 0
        for r in rows:
            suffix = r["code"][len(prefix):]
            if suffix.isdigit(): max_num = max(max_num, int(suffix))
        code = prefix + str(max_num + 1).zfill(digits)
    else:
        code = code_base
    base_code = code
    i = 1
    while conn.execute("SELECT 1 FROM documents WHERE code = ?", (code,)).fetchone():
        i += 1
        code = f"{base_code}_{i}"
    return code

def save_upload_stream(f, base, ext):
    storage_name = base + ext
    i = 1
    while os.path.exists(os.path.join(FILES_DIR, storage_name)):
        i += 1
        storage_name = f"{base}_{i}{ext}"
    dest_path = os.path.join(FILES_DIR, storage_name)
    h, size = hashlib.sha256(), 0
    with open(dest_path, "wb") as out:
        while True:
            chunk = f.stream.read(1024 * 1024)
            if not chunk: break
            out.write(chunk); h.update(chunk); size += len(chunk)
    return storage_name, dest_path, size, h.hexdigest()

# ---------- 登录与权限装饰器 ----------
def login_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            return "权限不足：此操作仅限管理员。", 403
        return f(*args, **kwargs)
    return decorated

@app.before_request
def load_logged_in_user():
    if request.endpoint == 'static':
        return

    g.user = None
    if "user_id" in session:
        now = datetime.datetime.now()
        last = session.get("last_activity")
        if last:
            try:
                last_dt = datetime.datetime.fromisoformat(last)
                if (now - last_dt).total_seconds() > 600:
                    session.clear()
                    flash("由于超过 10 分钟未操作，系统已自动退出登录。", "error")
                    return redirect(url_for("login", next=request.path))
            except ValueError:
                pass

        session["last_activity"] = now.isoformat()

        conn = get_db()
        try:
            g.user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        finally:
            conn.close()
        if g.user is None:
            session.clear()

# ---------- 页面模板 ----------
BASE_CSS = """
body{font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;margin:0;padding:24px;background:#f4f7f9;color:#1e293b;line-height:1.6}
h1{font-size:22px;margin:0 0 20px;display:flex;align-items:center;gap:10px;color:#0f172a}
a{color:#3b82f6;text-decoration:none;transition:color 0.2s}a:hover{color:#2563eb;text-decoration:underline}
.card{background:#fff;border-radius:12px;padding:24px;margin-bottom:20px;box-shadow:0 4px 6px -1px rgba(0,0,0,0.05),0 2px 4px -1px rgba(0,0,0,0.03);border:1px solid #e2e8f0}
input,select,button{font-size:14px;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;box-sizing:border-box;transition:all 0.2s;outline:none}
input:focus,select:focus{border-color:#3b82f6;box-shadow:0 0 0 3px rgba(59,130,246,0.1)}
button{background:#3b82f6;color:#fff;border:0;cursor:pointer;font-weight:500;display:inline-flex;align-items:center;justify-content:center;gap:6px}
button:hover{background:#2563eb;box-shadow:0 4px 6px -1px rgba(37,99,235,0.2)}
button.danger{background:#ef4444}button.danger:hover{background:#dc2626;box-shadow:0 4px 6px -1px rgba(220,38,38,0.2)}
button.green{background:#10b981}button.green:hover{background:#059669;box-shadow:0 4px 6px -1px rgba(5,150,105,0.2)}
button.gray{background:#64748b}button.gray:hover{background:#475569}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:14px 10px;border-bottom:1px solid #e2e8f0}
th{color:#475569;font-weight:600;background:#f8fafc;text-transform:uppercase;font-size:12px;letter-spacing:0.05em}
tr:hover td{background:#f8fafc}
code{background:#eff6ff;padding:4px 8px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:13px;color:#1d4ed8;font-weight:500}
.muted{color:#94a3b8;font-size:13px}
.breadcrumb{font-size:14px;margin-bottom:20px;color:#64748b;padding:14px 20px;background:#fff;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,0.05);border:1px solid #e2e8f0}
.breadcrumb a{font-weight:500}.breadcrumb span{margin:0 8px;color:#cbd5e1}
.folder-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:16px;margin-bottom:24px}
.folder-item{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px;display:flex;align-items:center;gap:12px;transition:all 0.2s;box-shadow:0 1px 2px rgba(0,0,0,0.02);color:#1e293b;text-decoration:none;position:relative}
.folder-item:hover{border-color:#3b82f6;box-shadow:0 10px 15px -3px rgba(59,130,246,0.1);transform:translateY(-2px);text-decoration:none;color:#1e293b}
.folder-icon{font-size:28px;line-height:1}
.folder-info{flex:1;overflow:hidden}
.folder-name{font-size:15px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.action-bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px}
.navbar{background:#fff;padding:12px 24px;margin-bottom:24px;border-radius:12px;display:flex;justify-content:space-between;align-items:center;box-shadow:0 1px 3px rgba(0,0,0,0.05);border:1px solid #e2e8f0}
.navbar .brand{font-weight:700;font-size:18px;color:#0f172a;display:flex;align-items:center;gap:8px}
.navbar a{margin-left:16px;font-size:14px;font-weight:500;color:#64748b}
.navbar a:hover{color:#3b82f6;text-decoration:none}
.navbar .active{color:#3b82f6;font-weight:bold}
.alert{background:#fef2f2;color:#b91c1c;padding:14px 20px;border-radius:8px;margin-bottom:20px;font-size:14px;border:1px solid #fecaca;display:flex;align-items:center;gap:10px}
.alert-success{background:#f0fdf4;color:#166534;padding:14px 20px;border-radius:8px;margin-bottom:20px;font-size:14px;border:1px solid #bbf7d0;display:flex;align-items:center;gap:10px}
.info-table{width:100%;border-collapse:collapse;margin:20px 0;font-size:14px}
.info-table td{padding:12px 0;border-bottom:1px dashed #e2e8f0;vertical-align:top}
.info-table td:first-child{width:140px;color:#64748b;font-weight:600}
.upload-box{background:#f8fafc;border:1px dashed #cbd5e1;border-radius:12px;padding:20px;margin-bottom:20px}
.edit-box{display:none;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:24px;margin-top:24px;box-shadow:inset 0 2px 4px rgba(0,0,0,0.02)}
.edit-box form{display:flex;flex-direction:column;gap:16px}
.edit-box label{font-weight:600;color:#475569;font-size:14px;margin-bottom:-8px}
"""

LOGIN_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>登录 - 项目文档库</title>
<style>""" + BASE_CSS + """
.login-box{max-width:400px;margin:100px auto;text-align:center}
.login-box h1{justify-content:center;margin-bottom:30px;font-size:28px}
.login-box form{display:flex;flex-direction:column;gap:20px}
.login-box input{width:100%;padding:12px 16px;font-size:16px}
.login-box button{width:100%;padding:12px;font-size:16px}
</style></head><body>
<div class="card login-box">
  <h1>📁 项目文档库</h1>
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, msg in messages %}<div class="alert{% if category == 'success' %}-success{% endif %}" style="justify-content:center">{{ msg }}</div>{% endfor %}
  {% endwith %}
  {% if error %}<div class="alert" style="justify-content:center">{{ error }}</div>{% endif %}
  <form method="post">
    <input name="username" placeholder="用户名" required autofocus>
    <input name="password" type="password" placeholder="密码" required>
    <button type="submit">登 录</button>
  </form>
</div>
</body></html>
"""

PROFILE_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>个人中心</title>
<style>""" + BASE_CSS + """
.profile-box{max-width:500px;margin:40px auto}
.profile-box form{display:flex;flex-direction:column;gap:14px}.profile-box input{width:100%;padding:10px}
</style></head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/">返回首页</a> | <a href="/logout">退出</a></span></div>
<div class="card profile-box">
  <h1>👤 个人中心</h1>
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, msg in messages %}<div class="alert{% if category == 'success' %}-success{% endif %}">{{ msg }}</div>{% endfor %}
  {% endwith %}
  <form method="post" action="/profile/change_password">
    <input name="old_password" type="password" placeholder="当前密码" required>
    <input name="new_password" type="password" placeholder="新密码（至少6位）" required minlength="6">
    <input name="confirm_password" type="password" placeholder="确认新密码" required minlength="6">
    <button type="submit" class="green">保存新密码</button>
  </form>
</div>
</body></html>
"""

USERS_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>用户管理</title><style>""" + BASE_CSS + """</style></head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/">返回首页</a> | <a href="/profile">个人中心</a> | <a href="/logout">退出</a></span></div>
<h1>👥 用户与权限管理</h1>
<div class="card">
  <h3 style="margin-top:0;font-size:16px;color:#0f172a">新建用户</h3>
  <form method="post" action="/admin/users/create" style="display:flex;gap:12px;flex-wrap:wrap">
    <input name="username" placeholder="用户名" required><input name="password" type="password" placeholder="初始密码" required minlength="6">
    <select name="role"><option value="user">普通用户</option><option value="admin">管理员</option></select>
    <button class="green">创建用户</button>
  </form>
</div>
<div class="card">
  <table>
    <tr><th>用户名</th><th>角色</th><th>看设备清单</th><th>看回收站</th><th>可见文件夹 (逗号分隔ID)</th><th>操作</th></tr>
    {% for u in users %}
    <tr>
      <td><strong>{{ u.username }}</strong></td>
      <td>{{ '管理员' if u.role == 'admin' else '普通用户' }}</td>
      <td>{{ '✅' if u.can_view_devices else '❌' }}</td>
      <td>{{ '✅' if u.can_view_trash else '❌' }}</td>
      <td><span class="muted">{{ u.allowed_folders or '全部' }}</span></td>
      <td>
        {% if u.id != g.user['id'] %}
        <button type="button" class="gray" style="padding:4px 10px;font-size:12px" onclick="document.getElementById('edit-u-{{ u.id }}').style.display='table-row'">修改权限</button>
        <form method="post" action="/admin/users/{{ u.id }}/delete" style="display:inline" onsubmit="return confirm('确认删除用户 {{ u.username }}？')"><button class="danger" style="padding:4px 10px;font-size:12px">删除</button></form>
        {% else %}<span class="muted">当前账号</span>{% endif %}
      </td>
    </tr>
    <tr id="edit-u-{{ u.id }}" style="display:none;background:#f8fafc">
      <form method="post" action="/admin/users/{{ u.id }}/update_perms" style="display:table-row">
        <td colspan="2"><strong>{{ u.username }}</strong> 的权限设置</td>
        <td><input type="checkbox" name="can_view_devices" {% if u.can_view_devices %}checked{% endif %}> 允许</td>
        <td><input type="checkbox" name="can_view_trash" {% if u.can_view_trash %}checked{% endif %}> 允许</td>
        <td><input name="allowed_folders" value="{{ u.allowed_folders or '' }}" placeholder="如: 1,2,3 (留空=全部)" style="width:100%;padding:6px"></td>
        <td><button type="submit" class="green" style="padding:4px 10px;font-size:12px">保存</button></td>
      </form>
    </tr>
    {% endfor %}
  </table>
</div>
</body></html>
"""

LOGS_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>操作日志</title><style>""" + BASE_CSS + """</style></head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/">返回首页</a> | <a href="/profile">个人中心</a> | <a href="/logout">退出</a></span></div>
<h1>📜 操作日志</h1>
<div class="card"><table><tr><th>时间</th><th>用户</th><th>动作</th><th>详情</th><th>IP</th></tr>
{% for r in logs %}<tr><td class="muted">{{ r.created_at }}</td><td>{{ r.username }}</td><td><code>{{ r.action_type }}</code></td><td>{{ r.detail }}</td><td class="muted">{{ r.ip }}</td></tr>{% endfor %}
</table></div></body></html>
"""

LIST_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>项目文档库</title><style>""" + BASE_CSS + """</style>
<script>
function toggleAll(source){var c=document.getElementsByClassName('row-checkbox');for(var i=0;i<c.length;i++)c[i].checked=source.checked;updateCount();}
function updateCount(){var c=document.getElementsByClassName('row-checkbox');var n=Array.from(c).filter(x=>x.checked).length;document.getElementById('selectedCount').innerText=n>0?"已选择 "+n+" 个文件":"";}
function batchDelete() {
    var codes = Array.from(document.querySelectorAll('.row-checkbox:checked')).map(function(cb) { return cb.value; });
    if (codes.length === 0) { alert('请先选择要删除的文件'); return; }
    if (!confirm('确认将选中的 ' + codes.length + ' 个文件移入回收站？')) return;
    var form = document.createElement('form'); form.method = 'POST'; form.action = '/batch_delete';
    var input = document.createElement('input'); input.type = 'hidden'; input.name = 'folder'; input.value = '{{ folder }}';
    form.appendChild(input);
    codes.forEach(function(code) {
        var i = document.createElement('input'); i.type = 'hidden'; i.name = 'codes'; i.value = code;
        form.appendChild(i);
    });
    document.body.appendChild(form); form.submit();
}
function singleDelete(code, folder) {
    if (!confirm('确认将 ' + code + ' 移入回收站？')) return;
    var form = document.createElement('form'); form.method = 'POST'; form.action = '/delete/' + encodeURIComponent(code);
    var input = document.createElement('input'); input.type = 'hidden'; input.name = 'folder'; input.value = folder;
    form.appendChild(input); document.body.appendChild(form); form.submit();
}
</script>
</head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span>
  <span><strong>{{ g.user['username'] }}</strong> |
    {% if g.user['can_view_devices'] or g.user['role']=='admin' %}<a href="/devices" style="color:#10b981;font-weight:bold">🖥️ 设备清单</a> | {% endif %}
    <a href="/profile">个人中心</a> |
    {% if g.user['role']=='admin' %}<a href="/admin/users">用户管理</a> | <a href="/admin/logs">操作日志</a> | {% endif %}
    {% if g.user['can_view_trash'] or g.user['role']=='admin' %}<a href="/trash">🗑️ 回收站</a> | {% endif %}
    <a href="/logout">退出</a>
  </span>
</div>

<div class="breadcrumb">
  <a href="/">🏠 全部</a>
  {% for b in breadcrumbs %}<span>/</span> <a href="/?folder={{ b.id }}">{{ b.name }}</a>{% endfor %}
  {% if breadcrumbs %}<span>/</span> <span style="color:#1e293b;font-weight:bold">{{ breadcrumbs[-1].name }}</span>{% endif %}
</div>

<div class="folder-grid">
  {% if breadcrumbs %}
    {% set parent_id = breadcrumbs[-2].id if breadcrumbs|length > 1 else None %}
    <a href="/?folder={{ parent_id or '' }}" class="folder-item" style="background:#f8fafc"><div class="folder-icon">⬅️</div><div class="folder-info"><div class="folder-name" style="color:#64748b">返回上一级</div></div></a>
  {% endif %}
  {% for f in subfolders %}
    <div class="folder-item" style="flex-direction:column;align-items:flex-start;padding:16px">
      <a href="/?folder={{ f.id }}" style="display:flex;align-items:center;gap:12px;width:100%">
        <div class="folder-icon">📁</div><div class="folder-info"><div class="folder-name">{{ f.name }}</div></div>
      </a>
      {% if g.user['role']=='admin' %}
      <div style="margin-top:12px;width:100%;text-align:right;border-top:1px solid #f1f5f9;padding-top:10px">
        <button type="button" class="gray" style="padding:4px 8px;font-size:12px" onclick="let t=document.getElementById('fmove-{{ f.id }}'); t.style.display=(t.style.display=='none'?'block':'none');">移动</button>
        <form id="fmove-{{ f.id }}" method="post" action="/folders/{{ f.id }}/move" style="display:none;margin-top:8px;gap:6px">
          <select name="parent_id" style="width:100%;font-size:12px;padding:6px">
            <option value="">根目录</option>{% for op in folder_tree if op.id != f.id %}<option value="{{ op.id }}">{{ '　' * op.depth }}{% if op.depth > 0 %}└ {% endif %}{{ op.name }}</option>{% endfor %}
          </select>
          <button type="submit" style="width:100%;margin-top:6px;font-size:12px;padding:6px">确认移动</button>
        </form>
      </div>
      {% endif %}
    </div>
  {% endfor %}
  {% if g.user['role']=='admin' %}
  <form method="post" action="/folders/new" class="folder-item" style="background:#f8fafc;border-style:dashed;padding:12px">
    <input type="hidden" name="parent_id" value="{{ folder if folder.isdigit() else '' }}">
    <input name="name" placeholder="新建文件夹" required style="flex:1;border:1px solid #cbd5e1;font-size:13px;padding:8px;border-radius:6px;outline:none">
    <button style="padding:8px 12px;font-size:14px;border-radius:6px">＋</button>
  </form>
  {% endif %}
</div>

<div class="card">
  <form method="get" action="/" style="display:flex;gap:12px">
    {% if folder %}<input type="hidden" name="folder" value="{{ folder }}">{% endif %}
    <input name="q" value="{{ q }}" autofocus placeholder="扫文件码/设备码/SN码直接跳转，或搜标题/项目/标签" style="flex:1">
    <button type="submit">搜索</button>
    {% if q %}<a href="/?folder={{ folder }}" style="align-self:center;font-size:14px;margin-left:8px">清除</a>{% endif %}
  </form>
</div>

{% if g.user['role'] == 'admin' %}
<div class="upload-box" style="background:#f0fdf4;border-color:#bbf7d0">
  <h3 style="margin-top:0;font-size:16px;color:#166534;margin-bottom:16px;display:flex;align-items:center;gap:8px">⚡ 批量上传（自动生成编码，仅管理员）</h3>
  <form method="post" action="/batch_upload" enctype="multipart/form-data" style="display:flex;gap:12px;flex-wrap:wrap;align-items:center">
    <input type="file" name="files" multiple required style="border:1px solid #cbd5e1;padding:8px;background:#fff">
    <select name="folder_id" style="border:1px solid #cbd5e1"><option value="">未分类（根目录）</option>{% for f in folder_tree %}<option value="{{ f.id }}" {% if folder == (f.id|string) %}selected{% endif %}>{{ '　' * f.depth }}{% if f.depth > 0 %}└ {% endif %}{{ f.name }}</option>{% endfor %}</select>
    <div style="display:flex;align-items:center;gap:8px">
      <span style="font-size:14px;color:#166534;font-weight:600">编码模板：</span>
      <input name="code_tmpl" value="DOC-{YYYYMMDD}-{000}" required style="width:200px;font-family:monospace;border:1px solid #cbd5e1">
    </div>
    <input name="project" placeholder="项目（可选）" style="border:1px solid #cbd5e1;width:130px">
    <input name="tags" placeholder="标签（可选）" style="border:1px solid #cbd5e1;width:130px">
    <button type="submit" class="green">批量上传</button>
  </form>
  <div style="margin-top:12px;font-size:13px;color:#15803d;background:#dcfce7;padding:10px;border-radius:6px">
    💡 可用变量：<code>{YYYYMMDD}</code> 当天日期，<code>{HHMMSS}</code> 时间，<code>{文件夹名}</code> 目标文件夹，<code>{000}</code> 自增流水号（如 {0000} 补齐4位）。
  </div>
</div>
{% endif %}

<div class="card">
  <h3 style="margin-top:0;font-size:16px;color:#0f172a;margin-bottom:16px">📄 单文件上传</h3>
  <form method="post" action="/upload" enctype="multipart/form-data" style="display:flex;gap:12px;flex-wrap:wrap;align-items:center">
    <input name="code" required placeholder="编码（条形码内容，必填）" style="min-width:200px">
    <input type="file" name="file" required>
    <input name="title" placeholder="标题（可留空）" style="flex:1;min-width:160px">
    <select name="folder_id"><option value="">未分类（根目录）</option>{% for f in folder_tree %}<option value="{{ f.id }}" {% if folder == (f.id|string) %}selected{% endif %}>{{ '　' * f.depth }}{% if f.depth > 0 %}└ {% endif %}{{ f.name }}</option>{% endfor %}</select>
    <input name="dev_code" placeholder="关联设备编码（选填）" style="width:160px">
    <input name="project" placeholder="项目（可选）" style="width:120px">
    <input name="tags" placeholder="标签（可选）" style="width:120px">
    <button type="submit">上传文件</button>
  </form>
</div>

<div class="card">
  <div class="action-bar">
    <div style="display:flex;align-items:center;gap:16px">
      <button type="button" class="danger" onclick="batchDelete()">批量删除</button>
      <span id="selectedCount" style="color:#dc2626;font-weight:600;font-size:14px"></span>
    </div>
  </div>
  <table>
    <tr><th style="width:40px"><input type="checkbox" onclick="toggleAll(this)" style="width:16px;height:16px"></th><th>编码</th><th>标题</th><th>关联设备</th><th>大小</th><th>上传时间</th><th>操作</th></tr>
    {% for r in rows %}
    <tr>
      <td><input type="checkbox" name="codes" value="{{ r.code }}" class="row-checkbox" onclick="updateCount()" style="width:16px;height:16px"></td>
      <td><a href="/d/{{ r.code }}"><code>{{ r.code }}</code></a></td>
      <td><strong>{{ r.title }}</strong></td>
      <td>{% if r.dev_code %}<a href="/devices/{{ r.dev_code }}" style="background:#eff6ff;color:#1d4ed8;padding:4px 8px;border-radius:6px;font-size:12px;font-weight:600">🖥️ {{ r.dev_code }}</a>{% else %}<span class="muted">—</span>{% endif %}</td>
      <td class="muted">{{ (r.size / 1024) | round(1) }} KB</td>
      <td class="muted">{{ r.created_at }}</td>
      <td style="white-space:nowrap">
        <a href="/d/{{ r.code }}"><button class="gray" style="padding:4px 10px;font-size:12px">详情</button></a>
        <a href="/download/{{ r.code }}" style="font-weight:500; margin-left: 12px">下载</a>
        <button type="button" class="danger" onclick="singleDelete('{{ r.code }}', '{{ folder }}')" style="padding:4px 10px;font-size:12px;margin-left:12px">删除</button>
      </td>
    </tr>{% endfor %}
  </table>
</div>
</body></html>
"""

DETAIL_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>{{ row.code }}</title>
<style>""" + BASE_CSS + """</style>
<script>
function toggleEdit(){var e=document.getElementById('edit-form'); e.style.display=(e.style.display=='none'||e.style.display=='')?'block':'none';}
</script>
</head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/">返回首页</a> | <a href="/logout">退出</a></span></div>
<h1>{{ row.title }}</h1>
<div class="card">
  <table class="info-table">
    <tr><td>文件编码</td><td><code style="font-size:18px">{{ row.code }}</code></td></tr>
    <tr><td>所在路径</td><td>
      <a href="/">🏠 全部</a>
      {% for b in path %}<span style="color:#cbd5e1;margin:0 6px">/</span> <a href="/?folder={{ b.id }}">{{ b.name }}</a>{% endfor %}
      {% if not path %}<span style="color:#cbd5e1;margin:0 6px">/</span><span class="muted">根目录</span>{% endif %}
    </td></tr>
    <tr><td>关联设备</td><td>
      {% if row.dev_code %}
        <a href="/devices/{{ row.dev_code }}" style="background:#eff6ff;color:#1d4ed8;padding:6px 12px;border-radius:8px;font-size:14px;font-weight:600;display:inline-flex;align-items:center;gap:6px">🖥️ 查看设备详情 ({{ row.dev_code }})</a>
      {% else %}
        <span class="muted">无</span>
      {% endif %}
    </td></tr>
    <tr><td>项目</td><td>{{ row.project or "—" }}</td></tr>
    <tr><td>标签</td><td>{{ row.tags or "—" }}</td></tr>
    <tr><td>原文件名</td><td>{{ row.orig_name }}</td></tr>
    <tr><td>文件大小</td><td>{{ (row.size / 1024) | round(1) }} KB</td></tr>
    <tr><td>上传时间</td><td>{{ row.created_at }}</td></tr>
    <tr><td>SHA256 校验</td><td style="word-break:break-all"><span class="muted">{{ row.sha256 }}</span></td></tr>
  </table>

  <p style="margin-top:28px;display:flex;gap:16px;flex-wrap:wrap">
    <a href="/download/{{ row.code }}"><button>下载文件</button></a>
    <a href="/preview/{{ row.code }}" target="_blank"><button class="green">预览文件</button></a>
    <button class="gray" onclick="toggleEdit()">编辑信息</button>
    <form method="post" action="/delete/{{ row.code }}" style="display:inline" onsubmit="return confirm('确认将 {{ row.code }} 移入回收站？')">
      <button class="danger">移入回收站</button>
    </form>
    <a href="/?folder={{ row.folder_id or '' }}"><button class="gray">← 返回文件夹</button></a>
  </p>

  <div class="edit-box" id="edit-form">
    <form method="post" action="/d/{{ row.code }}/edit">
      <h3 style="margin-top:0;color:#0f172a">修改文档信息</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div style="display:flex;flex-direction:column;gap:8px">
          <label>标题</label><input name="title" value="{{ row.title }}" required>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px">
          <label>关联设备编码</label><input name="dev_code" value="{{ row.dev_code or '' }}" placeholder="留空则解除绑定">
        </div>
        <div style="display:flex;flex-direction:column;gap:8px">
          <label>项目</label><input name="project" value="{{ row.project or '' }}">
        </div>
        <div style="display:flex;flex-direction:column;gap:8px">
          <label>标签（逗号分隔）</label><input name="tags" value="{{ row.tags or '' }}">
        </div>
      </div>
      <div style="display:flex;gap:12px;margin-top:8px">
        <button type="submit" class="green">保存修改</button>
        <button type="button" class="gray" onclick="toggleEdit()">取消</button>
      </div>
    </form>
  </div>
</div>
</body></html>
"""

TRASH_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>回收站</title><style>""" + BASE_CSS + """</style></head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/">返回首页</a> | <a href="/logout">退出</a></span></div>
<h1>🗑️ 回收站</h1>
<div class="card">
  <table>
    <tr><th>编码</th><th>标题</th><th>原文件名</th><th>操作</th></tr>
    {% for r in rows %}
    <tr>
      <td><code>{{ r.code }}</code></td>
      <td><strong>{{ r.title }}</strong></td>
      <td class="muted">{{ r.orig_name }}</td>
      <td style="white-space:nowrap">
        <a href="/d/{{ r.code }}"><button class="gray" style="padding:6px 12px;font-size:13px">详情</button></a>
        <form method="post" action="/restore/{{ r.code }}" style="display:inline"><button class="green" style="padding:6px 12px;font-size:13px;margin-left:8px">恢复</button></form>
      </td>
    </tr>
    {% else %}<tr><td colspan="4" class="muted" style="text-align:center;padding:30px">回收站是空的。</td></tr>{% endfor %}
  </table>
</div></body></html>
"""

DEVICES_LIST_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>设备清单</title><style>""" + BASE_CSS + """</style></head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span>
  <span><strong>{{ g.user['username'] }}</strong> | <a href="/">📁 文档首页</a> | <a href="/profile">个人中心</a> | <a href="/logout">退出</a></span>
</div>
<h1>🖥️ 设备清单</h1>

<div class="breadcrumb">
  <a href="/devices">🏠 全部设备</a>
  {% for b in breadcrumbs %}<span>/</span> <a href="/devices?folder={{ b.id }}">{{ b.name }}</a>{% endfor %}
</div>

<div class="card">
  <form method="get" action="/devices" style="display:flex;gap:12px">
    {% if folder %}<input type="hidden" name="folder" value="{{ folder }}">{% endif %}
    <input name="q" value="{{ q }}" autofocus placeholder="扫设备码/SN码直接跳转，或搜名称/型号" style="flex:1">
    <button type="submit">搜索</button>
    {% if q %}<a href="/devices?folder={{ folder }}" style="align-self:center;font-size:14px;margin-left:8px">清除</a>{% endif %}
  </form>
</div>

{% if q %}
<div class="alert" style="background:#eff6ff;color:#1d4ed8;border-color:#bfdbfe">
  🔍 当前正在搜索：“<strong>{{ q }}</strong>”（显示全库匹配结果）
</div>
{% endif %}

<div class="folder-grid">
  {% if breadcrumbs %}
    {% set parent_id = breadcrumbs[-2].id if breadcrumbs|length > 1 else None %}
    <a href="/devices?folder={{ parent_id or '' }}" class="folder-item" style="background:#f8fafc"><div class="folder-icon">⬅️</div><div class="folder-info"><div class="folder-name" style="color:#64748b">返回上一级</div></div></a>
  {% endif %}
  {% for f in subfolders %}
    <div class="folder-item" style="flex-direction:column;align-items:flex-start;padding:16px">
      <a href="/devices?folder={{ f.id }}" style="display:flex;align-items:center;gap:12px;width:100%">
        <div class="folder-icon">📂</div><div class="folder-info"><div class="folder-name">{{ f.name }}</div></div>
      </a>
    </div>
  {% endfor %}
  {% if g.user['role']=='admin' %}
  <form method="post" action="/dev_folders/new" class="folder-item" style="background:#f8fafc;border-style:dashed;padding:12px">
    <input type="hidden" name="parent_id" value="{{ folder if folder.isdigit() else '' }}">
    <input name="name" placeholder="新建设备分类" required style="flex:1;border:1px solid #cbd5e1;font-size:13px;padding:8px;border-radius:6px;outline:none">
    <button style="padding:8px 12px;font-size:14px;border-radius:6px">＋</button>
  </form>
  {% endif %}
</div>

{% if g.user['role']=='admin' %}
<div class="upload-box" style="background:#f0fdf4;border-color:#bbf7d0">
  <h3 style="margin-top:0;font-size:16px;color:#166534;margin-bottom:16px">➕ 新增设备 (归入当前分类)</h3>
  <form method="post" action="/devices/add" style="display:flex;gap:12px;flex-wrap:wrap;align-items:center">
    <input type="hidden" name="folder_id" value="{{ folder if folder.isdigit() else '' }}">
    <input name="dev_code" placeholder="设备编码 (必填)" required style="width:150px;font-weight:bold;border:1px solid #cbd5e1">
    <input name="name" placeholder="设备名称" required style="width:150px;border:1px solid #cbd5e1">
    <input name="model" placeholder="型号" style="width:120px;border:1px solid #cbd5e1">
    <input name="sn" placeholder="SN码" style="width:120px;border:1px solid #cbd5e1">
    <input name="location" placeholder="存放位置" style="width:120px;border:1px solid #cbd5e1">
    <input name="project" placeholder="所属项目" style="width:120px;border:1px solid #cbd5e1">
    <input name="linked_docs" placeholder="关联文件编码 (逗号隔开)" style="flex:1;min-width:200px;border:1px solid #cbd5e1">
    <button type="submit" class="green">添加设备</button>
  </form>
</div>
{% endif %}

<div class="card">
  <table>
    <tr><th>设备编码</th><th>设备名称</th><th>型号</th><th>SN码</th><th>存放位置</th><th>操作</th></tr>
    {% for r in rows %}
    <tr>
      <td><a href="/devices/{{ r.dev_code }}"><code style="font-weight:bold">{{ r.dev_code }}</code></a></td>
      <td><strong>{{ r.name }}</strong></td>
      <td>{{ r.model or "" }}</td>
      <td><code>{{ r.sn or "" }}</code></td>
      <td>{{ r.location or "" }}</td>
      <td style="white-space:nowrap">
        <a href="/devices/{{ r.dev_code }}"><button class="gray" style="padding:4px 10px;font-size:12px">详情</button></a>
        {% if g.user['role']=='admin' %}
        <form method="post" action="/devices/{{ r.id }}/delete" style="display:inline" onsubmit="return confirm('确认删除设备 {{ r.name }}？')"><button class="danger" style="padding:4px 10px;font-size:12px;margin-left:8px">删除</button></form>
        {% endif %}
      </td>
    </tr>
    {% else %}
    <tr><td colspan="6" class="muted" style="text-align:center;padding:30px">暂无设备。</td></tr>
    {% endfor %}
  </table>
</div>
</body></html>
"""

DEVICE_DETAIL_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>设备详情 - {{ row.dev_code }}</title>
<style>""" + BASE_CSS + """</style>
<script>
function toggleEdit(){var e=document.getElementById('edit-form'); e.style.display=(e.style.display=='none'||e.style.display=='')?'block':'none';}
</script>
</head><body>
<div class="navbar"><span class="brand">📁 项目文档库</span><span><a href="/devices">🖥️ 设备清单</a> | <a href="/logout">退出</a></span></div>
<h1>🖥️ 设备详情</h1>
<div class="card">
  <h2 style="margin-top:0;color:#0f172a">{{ row.name }}</h2>
  <table class="info-table">
    <tr><td>设备编码</td><td><code style="font-size:18px">{{ row.dev_code }}</code></td></tr>
    <tr><td>设备型号</td><td>{{ row.model or "—" }}</td></tr>
    <tr><td>SN 序列号</td><td><code>{{ row.sn or "—" }}</code></td></tr>
    <tr><td>存放位置</td><td>{{ row.location or "—" }}</td></tr>
    <tr><td>所属项目</td><td>{{ row.project or "—" }}</td></tr>
  </table>

  <div style="margin-top:28px;padding-top:20px;border-top:1px solid #e2e8f0">
    <h3 style="margin-top:0;font-size:16px;color:#0f172a">📄 关联文档</h3>
    {% if row.linked_docs %}
      <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px">
      {% for doc in row.linked_docs.split(',') %}
        {% if doc.strip() %}
          <a href="/d/{{ doc.strip() }}" style="display:inline-flex;align-items:center;background:#eff6ff;color:#1d4ed8;padding:8px 16px;border-radius:8px;font-size:14px;font-weight:500">📄 {{ doc.strip() }}</a>
        {% endif %}
      {% endfor %}
      </div>
    {% else %}
      <p class="muted">暂无关联文档。</p>
    {% endif %}
  </div>

  <div style="margin-top:32px;display:flex;gap:16px;flex-wrap:wrap">
    {% if g.user['role']=='admin' %}
    <button class="gray" onclick="toggleEdit()">编辑设备信息</button>
    <form method="post" action="/devices/{{ row.id }}/delete" style="display:inline" onsubmit="return confirm('确认删除设备 {{ row.dev_code }}？这会解除所有相关文档的绑定！')">
      <button class="danger">删除设备</button>
    </form>
    {% endif %}
    <a href="/devices?folder={{ row.folder_id or '' }}"><button class="gray">← 返回列表</button></a>
  </div>

  {% if g.user['role']=='admin' %}
  <div class="edit-box" id="edit-form">
    <form method="post" action="/devices/{{ row.id }}/update">
      <h3 style="margin-top:0;color:#0f172a">修改设备信息</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
        <div style="display:flex;flex-direction:column;gap:8px"><label>设备名称</label><input name="name" value="{{ row.name }}" required></div>
        <div style="display:flex;flex-direction:column;gap:8px"><label>设备型号</label><input name="model" value="{{ row.model or '' }}"></div>
        <div style="display:flex;flex-direction:column;gap:8px"><label>SN码</label><input name="sn" value="{{ row.sn or '' }}"></div>
        <div style="display:flex;flex-direction:column;gap:8px"><label>存放位置</label><input name="location" value="{{ row.location or '' }}"></div>
        <div style="display:flex;flex-direction:column;gap:8px"><label>所属项目</label><input name="project" value="{{ row.project or '' }}"></div>
        <div style="display:flex;flex-direction:column;gap:8px"><label>关联文档编码 (逗号隔开)</label><input name="linked_docs" value="{{ row.linked_docs or '' }}"></div>
      </div>
      <div style="display:flex;gap:12px;margin-top:8px">
        <button type="submit" class="green">保存修改</button>
        <button type="button" class="gray" onclick="toggleEdit()">取消</button>
      </div>
    </form>
  </div>
  {% endif %}
</div>
</body></html>
"""

# ---------- 认证路由 ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = get_db()
        try:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if not user or not check_password_hash(user["password_hash"], password):
                return render_template_string(LOGIN_TMPL, error="用户名或密码错误")

            session.clear()
            session.permanent = False
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            session["username"] = user["username"]
            session["last_activity"] = datetime.datetime.now().isoformat()

            log_action(conn, "登录系统", "用户登录成功")
            conn.commit()
        finally:
            conn.close()
        return redirect(url_for("index"))
    return render_template_string(LOGIN_TMPL)

@app.route("/logout")
def logout():
    if "user_id" in session:
        conn = get_db()
        try:
            log_action(conn, "退出系统", "用户主动退出")
            conn.commit()
        finally:
            conn.close()
    session.clear()
    return redirect(url_for("login"))

@app.route("/profile")
@login_required
def profile():
    return render_template_string(PROFILE_TMPL)

@app.route("/profile/change_password", methods=["POST"])
@login_required
def change_password():
    old_pw = request.form["old_password"]
    new_pw = request.form["new_password"]
    confirm_pw = request.form["confirm_password"]
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not check_password_hash(user["password_hash"], old_pw):
            flash("当前密码错误", "error")
        elif new_pw != confirm_pw:
            flash("两次输入的新密码不一致", "error")
        elif len(new_pw) < 6:
            flash("新密码长度至少 6 位", "error")
        else:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pw), user["id"]))
            log_action(conn, "修改密码", "用户修改了自身密码")
            conn.commit()
            flash("密码修改成功", "success")
    finally:
        conn.close()
    return redirect(url_for("profile"))

# ---------- 管理员路由 ----------
@app.route("/admin/users")
@admin_required
def admin_users():
    conn = get_db()
    try:
        users = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    finally:
        conn.close()
    return render_template_string(USERS_TMPL, users=users)

@app.route("/admin/users/create", methods=["POST"])
@admin_required
def admin_create_user():
    username = request.form["username"].strip()
    password = request.form["password"]
    role = request.form.get("role", "user")
    if role not in ("admin", "user"): role = "user"
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                     (username, generate_password_hash(password), role, datetime.datetime.now().isoformat(timespec="seconds")))
        log_action(conn, "创建用户", f"创建了用户 {username}")
        conn.commit()
    except sqlite3.IntegrityError:
        flash("用户名已存在")
        return redirect(url_for("admin_users"))
    finally:
        conn.close()
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:uid>/update_perms", methods=["POST"])
@admin_required
def admin_update_perms(uid):
    conn = get_db()
    try:
        can_dev = 1 if request.form.get("can_view_devices") else 0
        can_trash = 1 if request.form.get("can_view_trash") else 0
        allowed_folders = request.form.get("allowed_folders", "").strip()
        conn.execute("UPDATE users SET can_view_devices=?, can_view_trash=?, allowed_folders=? WHERE id=?",
                     (can_dev, can_trash, allowed_folders, uid))
        log_action(conn, "修改权限", f"修改了用户 ID {uid} 的权限")
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@admin_required
def admin_delete_user(uid):
    if uid == session["user_id"]:
        return "不能删除当前登录账号。", 400
    conn = get_db()
    try:
        user = conn.execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone()
        conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        if user: log_action(conn, "删除用户", f"删除了用户 {user['username']}")
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("admin_users"))

@app.route("/admin/logs")
@admin_required
def admin_logs():
    conn = get_db()
    try:
        logs = conn.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 1000").fetchall()
    finally:
        conn.close()
    return render_template_string(LOGS_TMPL, logs=logs)

# ---------- 文档业务路由 ----------
@app.route("/")
@login_required
def index():
    q = request.args.get("q", "").strip()
    folder = request.args.get("folder", "").strip()
    curr_fid = int(folder) if folder.isdigit() else None
    conn = get_db()
    try:
        allowed = get_allowed_folder_ids(conn)
        if allowed is not None and curr_fid is not None and curr_fid not in allowed:
            return "你没有权限查看该文件夹。", 403

        if q:
            dev_hit = conn.execute("SELECT dev_code FROM devices WHERE dev_code = ? COLLATE NOCASE OR sn = ? COLLATE NOCASE", (q, q)).fetchone()
            if dev_hit:
                return redirect(url_for("device_detail", dev_code=dev_hit["dev_code"]))
            hit = conn.execute("SELECT code FROM documents WHERE code = ? COLLATE NOCASE AND is_deleted = 0", (q,)).fetchone()
            if hit:
                return redirect(url_for("detail", code=hit["code"]))

        breadcrumbs = get_breadcrumbs(conn, curr_fid)
        folder_tree = get_folder_tree(conn)
        subfolders = conn.execute("SELECT id, name FROM folders WHERE parent_id IS ? ORDER BY name", (curr_fid,)).fetchall()
        if allowed is not None:
            subfolders = [f for f in subfolders if f["id"] in allowed]
            folder_tree = [f for f in folder_tree if f["id"] in allowed]

        if q:
            like = f"%{q}%"
            if allowed is None:
                sql = ("SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id "
                       "WHERE d.is_deleted = 0 AND (d.code LIKE ? OR d.title LIKE ? OR d.project LIKE ? OR d.tags LIKE ?) "
                       "ORDER BY d.id DESC")
                rows = conn.execute(sql, (like, like, like, like)).fetchall()
            else:
                if not allowed:
                    rows = []
                else:
                    ph = ",".join("?" * len(allowed))
                    sql = ("SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id "
                           f"WHERE d.is_deleted = 0 AND d.folder_id IN ({ph}) "
                           "AND (d.code LIKE ? OR d.title LIKE ? OR d.project LIKE ? OR d.tags LIKE ?) ORDER BY d.id DESC")
                    rows = conn.execute(sql, (*allowed, like, like, like, like)).fetchall()
        else:
            if allowed is None:
                sql = "SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id WHERE d.folder_id IS ? AND d.is_deleted = 0 ORDER BY d.id DESC"
                rows = conn.execute(sql, (curr_fid,)).fetchall()
            else:
                if curr_fid is None or curr_fid not in allowed:
                    rows = []
                else:
                    sql = "SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id WHERE d.folder_id IS ? AND d.is_deleted = 0 ORDER BY d.id DESC"
                    rows = conn.execute(sql, (curr_fid,)).fetchall()
    finally:
        conn.close()
    return render_template_string(LIST_TMPL, rows=rows, q=q, folder=folder, breadcrumbs=breadcrumbs,
                                  subfolders=subfolders, folder_tree=folder_tree)

@app.route("/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return "没有选择文件", 400
    code = request.form.get("code", "").strip()
    if not code:
        return "编码不能为空", 400
    title = request.form.get("title", "").strip() or os.path.splitext(f.filename)[0]
    dev_code = request.form.get("dev_code", "").strip()
    ext = safe_ext(f.filename)
    fid = request.form.get("folder_id", "").strip()
    fid = int(fid) if fid.isdigit() else None

    conn = get_db()
    try:
        if not can_access_folder(conn, fid):
            return "你没有权限向该文件夹上传文件。", 403

        dup = conn.execute("SELECT code FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if dup:
            return "编码已存在", 409

        storage_name, dest_path, size, sha = save_upload_stream(f, safe_filename(code), ext)
        try:
            conn.execute(
                "INSERT INTO documents (code,title,dev_code,orig_name,storage_name,mime,size,sha256,created_at,folder_id,is_deleted) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                (code, title, dev_code, f.filename, storage_name, f.mimetype, size, sha,
                 datetime.datetime.now().isoformat(timespec="seconds"), fid))
        except Exception:
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise

        if dev_code:
            dev_row = conn.execute("SELECT id, linked_docs FROM devices WHERE dev_code = ? COLLATE NOCASE", (dev_code,)).fetchone()
            if dev_row:
                existing_docs = [d.strip() for d in (dev_row["linked_docs"] or "").split(",") if d.strip()]
                if code not in existing_docs:
                    existing_docs.append(code)
                    conn.execute("UPDATE devices SET linked_docs = ? WHERE id = ?", (",".join(existing_docs), dev_row["id"]))

        log_action(conn, "上传文件", f"上传了文件 {code} ({title})")
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("detail", code=code))

@app.route("/batch_upload", methods=["POST"])
@login_required
@admin_required
def batch_upload():
    files = request.files.getlist('files')
    if not files or files[0].filename == '':
        return "没有选择文件", 400
    code_tmpl = request.form.get("code_tmpl", "").strip()
    if not code_tmpl:
        return "编码模板不能为空", 400
    project = request.form.get("project", "").strip()
    tags = request.form.get("tags", "").strip()
    fid_str = request.form.get("folder_id", "").strip()
    fid = int(fid_str) if fid_str.isdigit() else None

    conn = get_db()
    written = []
    ok_count, errors = 0, []
    try:
        folder_name = ""
        if fid:
            frow = conn.execute("SELECT name FROM folders WHERE id = ?", (fid,)).fetchone()
            if frow: folder_name = frow["name"]

        for f in files:
            if not f or not f.filename:
                continue
            ext = safe_ext(f.filename)
            title = os.path.splitext(f.filename)[0]
            storage_name = dest_path = None
            try:
                code = generate_auto_code(conn, code_tmpl, folder_name)
                storage_name, dest_path, size, sha = save_upload_stream(f, safe_filename(code), ext)
                written.append(dest_path)
                conn.execute(
                    "INSERT INTO documents (code,title,project,tags,orig_name,storage_name,mime,size,sha256,created_at,folder_id,is_deleted) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,0)",
                    (code, title, project, tags, f.filename, storage_name, f.mimetype, size, sha,
                     datetime.datetime.now().isoformat(timespec="seconds"), fid))
                ok_count += 1
            except Exception as e:
                if dest_path:
                    try: os.remove(dest_path)
                    except OSError: pass
                errors.append(f"{f.filename}: {e}")

        if ok_count:
            log_action(conn, "批量上传", f"批量上传成功 {ok_count} 个文件")
            conn.commit()
        else:
            conn.rollback()
    finally:
        conn.close()

    if errors:
        flash(f"批量上传完成：成功 {ok_count} 个，失败 {len(errors)} 个。首个错误：{errors[0]}", "error")
    else:
        flash(f"批量上传完成：成功 {ok_count} 个文件", "success")
    return redirect(url_for("index", folder=fid_str or None))

@app.route("/d/<path:code>")
@login_required
def detail(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id WHERE d.code = ? COLLATE NOCASE", (code,)).fetchone()
        if not row:
            abort(404)
        if not can_access_folder(conn, row["folder_id"]):
            return "你没有权限查看该文件。", 403
        path = get_breadcrumbs(conn, row["folder_id"])
    finally:
        conn.close()
    return render_template_string(DETAIL_TMPL, row=row, path=path)

@app.route("/d/<path:code>/edit", methods=["POST"])
@login_required
def edit_doc(code):
    title = request.form.get("title", "").strip()
    dev_code = request.form.get("dev_code", "").strip()
    project = request.form.get("project", "").strip()
    tags = request.form.get("tags", "").strip()

    conn = get_db()
    try:
        old_row = conn.execute("SELECT dev_code, folder_id FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if not old_row:
            return "文件不存在", 404
        if not can_access_folder(conn, old_row["folder_id"]):
            return "你没有权限修改该文件。", 403
        old_dev_code = old_row["dev_code"]

        conn.execute("UPDATE documents SET title=?, dev_code=?, project=?, tags=? WHERE code = ? COLLATE NOCASE",
                     (title, dev_code, project, tags, code))

        if old_dev_code != dev_code:
            if old_dev_code:
                old_dev = conn.execute("SELECT id, linked_docs FROM devices WHERE dev_code = ?", (old_dev_code,)).fetchone()
                if old_dev:
                    docs = [d for d in (old_dev["linked_docs"] or "").split(",") if d.strip() and d.strip() != code]
                    conn.execute("UPDATE devices SET linked_docs = ? WHERE id = ?", (",".join(docs), old_dev["id"]))
            if dev_code:
                new_dev = conn.execute("SELECT id, linked_docs FROM devices WHERE dev_code = ?", (dev_code,)).fetchone()
                if new_dev:
                    docs = [d.strip() for d in (new_dev["linked_docs"] or "").split(",") if d.strip()]
                    if code not in docs:
                        docs.append(code)
                        conn.execute("UPDATE devices SET linked_docs = ? WHERE id = ?", (",".join(docs), new_dev["id"]))

        log_action(conn, "编辑文件", f"修改了文件 {code} 的信息")
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("detail", code=code))

@app.route("/preview/<path:code>")
@login_required
def preview(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT storage_name, folder_id, mime FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if not row:
            abort(404)
        if not can_access_folder(conn, row["folder_id"]):
            abort(403)
        mime = (row["mime"] or "").lower()
        inline = mime in INLINE_MIME
        path = safe_file_path(row["storage_name"])
    finally:
        conn.close()

    resp = send_file(path, mimetype=mime or "application/octet-stream", as_attachment=not inline)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if not inline:
        resp.headers.setdefault("Content-Disposition", "attachment")
    return resp

@app.route("/download/<path:code>")
@login_required
def download(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT storage_name, orig_name, folder_id FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if not row:
            abort(404)
        if not can_access_folder(conn, row["folder_id"]):
            abort(403)
        path = safe_file_path(row["storage_name"])
    finally:
        conn.close()
    return send_file(path, as_attachment=True, download_name=row["orig_name"])

@app.route("/delete/<path:code>", methods=["POST"])
@login_required
def delete_doc(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT folder_id FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if row and can_access_folder(conn, row["folder_id"]):
            conn.execute("UPDATE documents SET is_deleted = 1 WHERE code = ? COLLATE NOCASE", (code,))
            log_action(conn, "删除文件", f"将文件 {code} 移入回收站")
            conn.commit()
    finally:
        conn.close()
    return redirect(url_for("index", folder=request.form.get("folder", "")))

@app.route("/batch_delete", methods=["POST"])
@login_required
def batch_delete():
    codes = request.form.getlist("codes")
    if codes:
        conn = get_db()
        try:
            allowed_codes = [c for c in codes if can_access_doc(conn, c)]
            if allowed_codes:
                placeholders = ",".join("?" * len(allowed_codes))
                conn.execute(f"UPDATE documents SET is_deleted = 1 WHERE code IN ({placeholders})", allowed_codes)
                log_action(conn, "批量删除", f"批量将 {len(allowed_codes)} 个文件移入回收站")
                conn.commit()
        finally:
            conn.close()
    return redirect(url_for("index", folder=request.form.get("folder", "")))

@app.route("/trash")
@login_required
def trash():
    if not (g.user["can_view_trash"] or session.get("role") == "admin"):
        return "你没有权限查看回收站。", 403
    conn = get_db()
    try:
        allowed = get_allowed_folder_ids(conn)
        if allowed is None:
            rows = conn.execute("SELECT * FROM documents WHERE is_deleted = 1 ORDER BY id DESC").fetchall()
        elif not allowed:
            rows = []
        else:
            ph = ",".join("?" * len(allowed))
            rows = conn.execute(f"SELECT * FROM documents WHERE is_deleted = 1 AND folder_id IN ({ph}) ORDER BY id DESC", allowed).fetchall()
    finally:
        conn.close()
    return render_template_string(TRASH_TMPL, rows=rows)

@app.route("/restore/<path:code>", methods=["POST"])
@login_required
def restore_doc(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT folder_id FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if row and can_access_folder(conn, row["folder_id"]):
            conn.execute("UPDATE documents SET is_deleted = 0 WHERE code = ? COLLATE NOCASE", (code,))
            log_action(conn, "恢复文件", f"从回收站恢复了文件 {code}")
            conn.commit()
    finally:
        conn.close()
    return redirect(url_for("trash"))

@app.route("/folders/new", methods=["POST"])
@login_required
@admin_required
def folder_new():
    name = request.form.get("name", "").strip()
    parent_id = request.form.get("parent_id", "").strip()
    pid = int(parent_id) if parent_id.isdigit() else None
    if name:
        conn = get_db()
        try:
            conn.execute("INSERT INTO folders (name, parent_id, created_at) VALUES (?,?,?)",
                         (name, pid, datetime.datetime.now().isoformat(timespec="seconds")))
            log_action(conn, "新建文件夹", f"创建了文档文件夹 {name}")
            conn.commit()
        except sqlite3.IntegrityError:
            pass
        finally:
            conn.close()
    return redirect(url_for("index", folder=parent_id or None))

@app.route("/folders/<int:fid>/move", methods=["POST"])
@login_required
@admin_required
def move_folder(fid):
    new_parent_id = request.form.get("parent_id", "").strip()
    pid = int(new_parent_id) if new_parent_id.isdigit() else None
    conn = get_db()
    try:
        curr = pid
        while curr:
            if curr == fid:
                return "不能移动到自身或自身的子文件夹里。", 400
            row = conn.execute("SELECT parent_id FROM folders WHERE id = ?", (curr,)).fetchone()
            curr = row["parent_id"] if row else None
        conn.execute("UPDATE folders SET parent_id = ? WHERE id = ?", (pid, fid))
        log_action(conn, "移动文件夹", f"移动了文档文件夹 ID: {fid}")
        conn.commit()
    finally:
        conn.close()
    return redirect(request.referrer or url_for("index"))

# ---------- 设备业务路由 ----------
@app.route("/devices")
@login_required
def devices():
    if not (g.user["can_view_devices"] or session.get("role") == "admin"):
        return "你没有权限查看设备清单。", 403
    q = request.args.get("q", "").strip()
    folder = request.args.get("folder", "").strip()
    curr_fid = int(folder) if folder.isdigit() else None
    conn = get_db()
    try:
        if q:
            hit = conn.execute("SELECT dev_code FROM devices WHERE dev_code = ? COLLATE NOCASE OR sn = ? COLLATE NOCASE", (q, q)).fetchone()
            if hit:
                return redirect(url_for("device_detail", dev_code=hit["dev_code"]))

        breadcrumbs = get_breadcrumbs(conn, curr_fid, is_dev=True)
        dev_folder_tree = get_folder_tree(conn, is_dev=True)
        subfolders = conn.execute("SELECT id, name FROM dev_folders WHERE parent_id IS ? ORDER BY name", (curr_fid,)).fetchall()
        if q:
            like = f"%{q}%"
            sql = "SELECT * FROM devices WHERE dev_code LIKE ? OR name LIKE ? OR model LIKE ? OR sn LIKE ? ORDER BY id DESC"
            rows = conn.execute(sql, (like, like, like, like)).fetchall()
        else:
            sql = "SELECT * FROM devices WHERE folder_id IS ? ORDER BY id DESC"
            rows = conn.execute(sql, (curr_fid,)).fetchall()
    finally:
        conn.close()
    return render_template_string(DEVICES_LIST_TMPL, rows=rows, q=q, folder=folder, breadcrumbs=breadcrumbs,
                                  subfolders=subfolders, dev_folder_tree=dev_folder_tree)

@app.route("/devices/<path:dev_code>")
@login_required
def device_detail(dev_code):
    if not (g.user["can_view_devices"] or session.get("role") == "admin"):
        return "你没有权限查看设备详情。", 403
    conn = get_db()
    try:
        row = conn.execute("SELECT d.*, f.name AS folder_name FROM devices d LEFT JOIN dev_folders f ON d.folder_id = f.id WHERE d.dev_code = ? COLLATE NOCASE", (dev_code,)).fetchone()
    finally:
        conn.close()
    if not row:
        abort(404)
    return render_template_string(DEVICE_DETAIL_TMPL, row=row)

@app.route("/devices/<int:did>/update", methods=["POST"])
@login_required
@admin_required
def update_device(did):
    name = request.form.get("name", "").strip()
    model = request.form.get("model", "").strip()
    sn = request.form.get("sn", "").strip()
    location = request.form.get("location", "").strip()
    project = request.form.get("project", "").strip()
    linked_docs_str = request.form.get("linked_docs", "").strip()

    conn = get_db()
    try:
        old_row = conn.execute("SELECT dev_code, linked_docs FROM devices WHERE id = ?", (did,)).fetchone()
        if not old_row:
            return "设备不存在", 404
        dev_code = old_row["dev_code"]
        old_linked = set(d.strip() for d in (old_row["linked_docs"] or "").split(",") if d.strip())
        new_linked = set(d.strip() for d in linked_docs_str.split(",") if d.strip())

        conn.execute("UPDATE devices SET name=?, model=?, sn=?, location=?, project=?, linked_docs=? WHERE id=?",
                     (name, model, sn, location, project, linked_docs_str, did))

        for doc in (old_linked - new_linked):
            conn.execute("UPDATE documents SET dev_code = NULL WHERE code = ? AND dev_code = ?", (doc, dev_code))
        for doc in (new_linked - old_linked):
            conn.execute("UPDATE documents SET dev_code = ? WHERE code = ?", (dev_code, doc))

        log_action(conn, "修改设备", f"修改了设备 {dev_code} 的信息")
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("device_detail", dev_code=dev_code))

@app.route("/dev_folders/new", methods=["POST"])
@login_required
@admin_required
def dev_folder_new():
    name = request.form.get("name", "").strip()
    parent_id = request.form.get("parent_id", "").strip()
    pid = int(parent_id) if parent_id.isdigit() else None
    if name:
        conn = get_db()
        try:
            conn.execute("INSERT INTO dev_folders (name, parent_id, created_at) VALUES (?,?,?)",
                         (name, pid, datetime.datetime.now().isoformat(timespec="seconds")))
            log_action(conn, "新建设备分类", f"创建了设备分类 {name}")
            conn.commit()
        except sqlite3.IntegrityError:
            pass
        finally:
            conn.close()
    return redirect(url_for("devices", folder=parent_id or None))

@app.route("/devices/add", methods=["POST"])
@login_required
@admin_required
def add_device():
    dev_code = request.form.get("dev_code", "").strip()
    name = request.form.get("name", "").strip()
    if not dev_code or not name:
        return "设备编码和名称不能为空", 400
    fid = request.form.get("folder_id", "").strip()
    fid = int(fid) if fid.isdigit() else None
    linked_docs_str = request.form.get("linked_docs", "").strip()

    conn = get_db()
    try:
        conn.execute("INSERT INTO devices (dev_code, name, model, sn, location, project, linked_docs, folder_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     (dev_code, name, request.form.get("model", "").strip(), request.form.get("sn", "").strip(),
                      request.form.get("location", "").strip(), request.form.get("project", "").strip(),
                      linked_docs_str, fid, datetime.datetime.now().isoformat(timespec="seconds")))

        if linked_docs_str:
            for dc in [d.strip() for d in linked_docs_str.split(",") if d.strip()]:
                conn.execute("UPDATE documents SET dev_code = ? WHERE code = ? COLLATE NOCASE", (dev_code, dc))

        log_action(conn, "新增设备", f"添加了设备 {dev_code} ({name})")
        conn.commit()
    except sqlite3.IntegrityError:
        return "该设备编码已存在，请换一个。", 400
    finally:
        conn.close()
    return redirect(url_for("devices", folder=fid or ""))

@app.route("/devices/<int:did>/delete", methods=["POST"])
@login_required
@admin_required
def delete_device(did):
    conn = get_db()
    try:
        row = conn.execute("SELECT dev_code, name, folder_id FROM devices WHERE id = ?", (did,)).fetchone()
        if row:
            conn.execute("UPDATE documents SET dev_code = NULL WHERE dev_code = ?", (row["dev_code"],))
            conn.execute("DELETE FROM devices WHERE id = ?", (did,))
            log_action(conn, "删除设备", f"删除了设备 {row['dev_code']} ({row['name']})")
            conn.commit()
    finally:
        conn.close()
    return redirect(url_for("devices", folder=row["folder_id"] or "" if row else ""))

# ---------- 全局错误处理 ----------
@app.errorhandler(403)
def forbidden(e):
    return "权限不足：你没有权限执行此操作或查看此页面。", 403

@app.errorhandler(404)
def not_found(e):
    return "页面或文件不存在。", 404

# ---------- 启动 ----------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)