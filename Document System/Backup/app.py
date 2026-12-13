import os
import re
import uuid
import sqlite3
import hashlib
import datetime
from flask import (Flask, request, redirect, url_for, send_file,
                   render_template_string, abort)

# ---------- 目录与配置 ----------
BASE_DIR  = os.path.dirname(os.path.abspath(__file__))
DATA_DIR  = os.path.join(BASE_DIR, "data")
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH   = os.path.join(DATA_DIR, "docs.db")
os.makedirs(FILES_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024  # 单文件上限 500MB

# ---------- 数据库 ----------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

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
        if "folder_id" not in doc_cols:
            conn.execute("ALTER TABLE documents ADD COLUMN folder_id INTEGER")
        if "is_deleted" not in doc_cols:
            conn.execute("ALTER TABLE documents ADD COLUMN is_deleted INTEGER DEFAULT 0")

        folder_info = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='folders'").fetchone()
        if folder_info and "UNIQUE" in folder_info["sql"].upper():
            conn.execute("ALTER TABLE folders RENAME TO folders_old")
            conn.execute("""
            CREATE TABLE folders (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                parent_id  INTEGER,
                created_at TEXT NOT NULL
            )""")
            old_cols = [r["name"] for r in conn.execute("PRAGMA table_info(folders_old)")]
            if "parent_id" in old_cols:
                conn.execute("INSERT INTO folders (id, name, parent_id, created_at) SELECT id, name, parent_id, created_at FROM folders_old")
            else:
                conn.execute("INSERT INTO folders (id, name, parent_id, created_at) SELECT id, name, NULL, created_at FROM folders_old")
            conn.execute("DROP TABLE folders_old")
        else:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS folders (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                parent_id  INTEGER,
                created_at TEXT NOT NULL
            )""")
            folder_cols = [r["name"] for r in conn.execute("PRAGMA table_info(folders)")]
            if "parent_id" not in folder_cols:
                conn.execute("ALTER TABLE folders ADD COLUMN parent_id INTEGER")

        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_folder_name_parent ON folders(parent_id, name)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_code ON documents(code)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_folder ON documents(folder_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_parent ON folders(parent_id)")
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

def get_breadcrumbs(conn, folder_id):
    breadcrumbs = []
    curr = folder_id
    while curr:
        row = conn.execute("SELECT id, name, parent_id FROM folders WHERE id = ?", (curr,)).fetchone()
        if not row: break
        breadcrumbs.insert(0, dict(row))
        curr = row["parent_id"]
    return breadcrumbs

def get_folder_tree(conn, parent_id=None, depth=0):
    folders = conn.execute(
        "SELECT id, name FROM folders WHERE parent_id IS ? ORDER BY name", 
        (parent_id,)
    ).fetchall()
    tree = []
    for f in folders:
        tree.append({"id": f["id"], "name": f["name"], "depth": depth})
        tree.extend(get_folder_tree(conn, f["id"], depth + 1))
    return tree

def generate_auto_code(conn, tmpl, folder_name=""):
    now = datetime.datetime.now()
    code_base = tmpl.replace("{YYYY}", now.strftime("%Y"))
    code_base = code_base.replace("{MM}", now.strftime("%m"))
    code_base = code_base.replace("{DD}", now.strftime("%d"))
    code_base = code_base.replace("{YYYYMMDD}", now.strftime("%Y%m%d"))
    code_base = code_base.replace("{HHMMSS}", now.strftime("%H%M%S"))
    code_base = code_base.replace("{文件夹名}", folder_name or "根目录")
    
    match = re.search(r'\{(\d+)\}', code_base)
    if match:
        digits = len(match.group(1))
        prefix = code_base[:match.start()]
        rows = conn.execute("SELECT code FROM documents WHERE code LIKE ?", (prefix + '%',)).fetchall()
        max_num = 0
        for r in rows:
            suffix = r["code"][len(prefix):]
            if suffix.isdigit():
                max_num = max(max_num, int(suffix))
        next_num = max_num + 1
        code = prefix + str(next_num).zfill(digits)
    else:
        code = code_base
        
    base_code = code
    i = 1
    while conn.execute("SELECT 1 FROM documents WHERE code = ?", (code,)).fetchone():
        i += 1
        code = f"{base_code}_{i}"
    return code

# ---------- 页面样式与模板 ----------
BASE_CSS = """
body{font-family:system-ui,"Microsoft YaHei",sans-serif;margin:0;padding:24px;background:#f5f6f8;color:#222;line-height:1.5}
h1{font-size:20px;margin:0 0 16px}
a{color:#2563eb;text-decoration:none}
a:hover{text-decoration:underline}
.card{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:16px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
input,select,button{font-size:14px;padding:7px 10px;border:1px solid #ccd;border-radius:6px;background:#fff;box-sizing:border-box}
button{background:#2563eb;color:#fff;border:0;cursor:pointer;transition:background .2s}
button:hover{background:#1d4ed8}
button.danger{background:#dc2626}button.danger:hover{background:#b91c1c}
button.green{background:#059669}button.green:hover{background:#047857}
button.gray{background:#64748b}button.gray:hover{background:#475569}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 6px;border-bottom:1px solid #eef0f3}
th{color:#667;font-weight:600;background:#f8fafc}
code{background:#eef2ff;padding:2px 6px;border-radius:4px;font-size:13px;color:#3730a3}
.muted{color:#889;font-size:12px}
.breadcrumb{font-size:14px;margin-bottom:16px;color:#667;padding:10px 16px;background:#fff;border-radius:8px;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.breadcrumb a{color:#2563eb;font-weight:bold}
.breadcrumb span{margin:0 6px;color:#ccc}
.folder-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.folder-item{background:#fff;border:1px solid #eef0f3;border-radius:8px;padding:12px;display:flex;align-items:center;gap:8px;transition:all 0.2s;box-shadow:0 1px 2px rgba(0,0,0,.05);color:#222;text-decoration:none}
.folder-item:hover{border-color:#2563eb;box-shadow:0 2px 6px rgba(37,99,235,.15);transform:translateY(-1px);text-decoration:none}
.folder-icon{font-size:24px}
.folder-info{flex:1;overflow:hidden}
.folder-name{font-size:14px;font-weight:bold;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.action-bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
"""

LIST_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>项目文档库</title><style>""" + BASE_CSS + """</style>
<script>
function toggleAll(source) {
    var checkboxes = document.getElementsByClassName('row-checkbox');
    for (var i = 0; i < checkboxes.length; i++) {
        checkboxes[i].checked = source.checked;
    }
    updateCount();
}
function updateCount() {
    var checkboxes = document.getElementsByClassName('row-checkbox');
    var count = Array.from(checkboxes).filter(c => c.checked).length;
    document.getElementById('selectedCount').innerText = count > 0 ? "已选择 " + count + " 个文件" : "";
}
</script>
</head><body>
<h1>📁 项目文档库 <a href="/trash" style="font-size:14px;font-weight:normal;margin-left:12px;color:#dc2626">🗑️ 回收站</a></h1>

<div class="breadcrumb">
  <a href="/">🏠 全部</a>
  {% for b in breadcrumbs %}
    <span>/</span> <a href="/?folder={{ b.id }}">{{ b.name }}</a>
  {% endfor %}
  {% if breadcrumbs %}
    <span>/</span> <span style="color:#333;font-weight:bold">{{ breadcrumbs[-1].name }}</span>
  {% endif %}
</div>

<div class="folder-grid">
  {% if breadcrumbs %}
    {% set parent_id = breadcrumbs[-2].id if breadcrumbs|length > 1 else None %}
    <a href="/?folder={{ parent_id or '' }}" class="folder-item" style="background:#f8fafc">
      <div class="folder-icon">⬅️</div>
      <div class="folder-info"><div class="folder-name" style="color:#667">返回上一级</div></div>
    </a>
  {% endif %}
  
  {% for f in subfolders %}
    <a href="/?folder={{ f.id }}" class="folder-item">
      <div class="folder-icon">📁</div>
      <div class="folder-info"><div class="folder-name">{{ f.name }}</div></div>
    </a>
  {% endfor %}
  
  <form method="post" action="/folders/new" class="folder-item" style="background:#fff;border-style:dashed;padding:8px">
    <input type="hidden" name="parent_id" value="{{ folder if folder.isdigit() else '' }}">
    <input name="name" placeholder="新建文件夹" required style="flex:1;border:0;font-size:13px;padding:4px;outline:none">
    <button style="padding:4px 8px;font-size:13px;border-radius:4px">＋</button>
  </form>
</div>

<div class="card">
  <form method="get" action="/" style="display:flex;gap:8px">
    {% if folder %}<input type="hidden" name="folder" value="{{ folder }}">{% endif %}
    <input name="q" value="{{ q }}" autofocus
           placeholder="扫码或输入编码（完全匹配直接跳转），也可搜标题/项目/标签" style="flex:1">
    <button type="submit">搜索</button>
    {% if q %}<a href="/?folder={{ folder }}" style="align-self:center;font-size:14px;margin-left:8px">清除</a>{% endif %}
  </form>
</div>

<div class="card" style="background:#f0fdf4;border:1px solid #bbf7d0">
  <h3 style="margin-top:0;font-size:15px;color:#166534;margin-bottom:12px">⚡ 批量上传（自动生成编码）</h3>
  <form method="post" action="/batch_upload" enctype="multipart/form-data"
        style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
    <input type="file" name="files" multiple required style="border:1px solid #ccd;padding:5px;background:#fff">
    <select name="folder_id">
      <option value="">未分类（根目录）</option>
      {% for f in folder_tree %}
        <option value="{{ f.id }}" {% if folder == (f.id|string) %}selected{% endif %}>
          {{ '　' * f.depth }}{% if f.depth > 0 %}└ {% endif %}{{ f.name }}
        </option>
      {% endfor %}
    </select>
    <div style="display:flex;align-items:center;gap:4px">
      <span style="font-size:13px;color:#166534;font-weight:bold">编码模板：</span>
      <input name="code_tmpl" value="DOC-{YYYYMMDD}-{000}" required style="width:180px;font-family:monospace">
    </div>
    <input name="project" placeholder="项目（可选）" style="width:120px">
    <input name="tags" placeholder="标签，逗号分隔" style="width:120px">
    <button type="submit" class="green">批量上传</button>
  </form>
  <div class="muted" style="margin-top:10px;font-size:12px;color:#15803d">
    💡 可用变量：<code>{YYYYMMDD}</code> 当天日期，<code>{HHMMSS}</code> 时间，<code>{文件夹名}</code> 目标文件夹，<code>{000}</code> 自增流水号。
  </div>
</div>

<div class="card">
  <h3 style="margin-top:0;font-size:15px;color:#1e293b;margin-bottom:12px">📄 单文件上传（手动输入编码/扫码）</h3>
  <form method="post" action="/upload" enctype="multipart/form-data"
        style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
    <input name="code" required placeholder="编码（条形码内容，必填）" style="min-width:200px">
    <input type="file" name="file" required>
    <input name="title" placeholder="标题（可留空）" style="flex:1;min-width:160px">
    <select name="folder_id">
      <option value="">未分类（根目录）</option>
      {% for f in folder_tree %}
        <option value="{{ f.id }}" {% if folder == (f.id|string) %}selected{% endif %}>
          {{ '　' * f.depth }}{% if f.depth > 0 %}└ {% endif %}{{ f.name }}
        </option>
      {% endfor %}
    </select>
    <input name="project" placeholder="项目（可选）" style="width:120px">
    <input name="tags" placeholder="标签，逗号分隔" style="width:120px">
    <button type="submit">上传</button>
  </form>
</div>

<div class="card">
  <form method="post" action="/batch_delete" id="batchForm">
    <input type="hidden" name="folder" value="{{ folder }}">
    <div class="action-bar">
      <div style="display:flex;align-items:center;gap:12px">
        <button type="submit" class="danger" onclick="return confirm('确认将选中的文件移入回收站？')">批量删除</button>
        <span id="selectedCount" class="muted" style="font-weight:bold;color:#dc2626"></span>
      </div>
    </div>
    
    <table>
      <tr>
        <th style="width:30px"><input type="checkbox" onclick="toggleAll(this)"></th>
        <th>编码</th><th>标题</th><th>项目</th><th>标签</th><th>大小</th><th>上传时间</th><th>操作</th>
      </tr>
      {% for r in rows %}
      <tr>
        <td><input type="checkbox" name="codes" value="{{ r.code }}" class="row-checkbox" onclick="updateCount()"></td>
        <td><a href="/d/{{ r.code }}"><code>{{ r.code }}</code></a></td>
        <td>{{ r.title }}</td>
        <td>{{ r.project or "" }}</td>
        <td>{{ r.tags or "" }}</td>
        <td class="muted">{{ (r.size / 1024) | round(1) }} KB</td>
        <td class="muted">{{ r.created_at }}</td>
        <td style="white-space:nowrap">
          <a href="/download/{{ r.code }}">下载</a>
          <button type="button" class="danger" style="padding:2px 8px;font-size:12px;margin-left:8px" 
                  onclick="if(confirm('确认将 {{ r.code }} 移入回收站？')) { let f = document.createElement('form'); f.method='POST'; f.action='/delete/{{ r.code }}'; let i = document.createElement('input'); i.type='hidden'; i.name='folder'; i.value='{{ folder }}'; f.appendChild(i); document.body.appendChild(f); f.submit(); }">删除</button>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="8" class="muted" style="text-align:center;padding:24px">当前目录下还没有文件。</td></tr>
      {% endfor %}
    </table>
  </form>
</div>
</body></html>
"""

DETAIL_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>{{ row.code }}</title><style>""" + BASE_CSS + """</style></head><body>
<h1>{{ row.title }}</h1>
<div class="card">
  <p style="margin:8px 0;font-size:14px">编码：<code style="font-size:18px">{{ row.code }}</code></p>
  <p style="margin:8px 0;font-size:14px">当前文件夹：{{ row.folder_name or "根目录 / 未分类" }}</p>
  <p style="margin:8px 0;font-size:14px">项目：{{ row.project or "—" }}</p>
  <p style="margin:8px 0;font-size:14px">标签：{{ row.tags or "—" }}</p>
  <p style="margin:8px 0;font-size:14px">原文件名：{{ row.orig_name }}</p>
  <p style="margin:8px 0;font-size:14px">大小：{{ (row.size / 1024) | round(1) }} KB</p>
  <p style="margin:8px 0;font-size:14px">上传时间：{{ row.created_at }}</p>

  <p style="margin-top:24px;display:flex;gap:12px;align-items:center;flex-wrap:wrap">
    <a href="/download/{{ row.code }}"><button>下载</button></a>
    <a href="/preview/{{ row.code }}" target="_blank"><button class="green">预览</button></a>
    <form method="post" action="/delete/{{ row.code }}" style="display:inline"
          onsubmit="return confirm('确认将 {{ row.code }} 移入回收站？')">
      <button class="danger">移入回收站</button>
    </form>
    &nbsp;&nbsp;<a href="/?folder={{ row.folder_id or '' }}">← 返回文件夹</a>
  </p>

  <div style="margin-top:24px;padding-top:20px;border-top:1px solid #eee">
    <form method="post" action="/move/{{ row.code }}" style="display:flex;gap:8px;align-items:center">
      <span style="font-size:14px;font-weight:bold">修改所在文件夹：</span>
      <select name="folder_id">
        <option value="">根目录 / 未分类</option>
        {% for f in folder_tree %}
          <option value="{{ f.id }}" {% if row.folder_id == f.id %}selected{% endif %}>
            {{ '　' * f.depth }}{% if f.depth > 0 %}└ {% endif %}{{ f.name }}
          </option>
        {% endfor %}
      </select>
      <button class="gray">移动</button>
    </form>
  </div>
</div>
</body></html>
"""

TRASH_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>回收站</title><style>""" + BASE_CSS + """</style>
<script>
function toggleAll(source) {
    var checkboxes = document.getElementsByClassName('row-checkbox');
    for (var i = 0; i < checkboxes.length; i++) checkboxes[i].checked = source.checked;
    updateCount();
}
function updateCount() {
    var checkboxes = document.getElementsByClassName('row-checkbox');
    var count = Array.from(checkboxes).filter(c => c.checked).length;
    document.getElementById('selectedCount').innerText = count > 0 ? "已选择 " + count + " 个文件" : "";
}
</script>
</head><body>
<h1>🗑️ 回收站 <a href="/" style="font-size:14px;font-weight:normal;margin-left:12px">← 返回文档库</a></h1>

<div class="card">
  <form method="post" action="/batch_destroy">
    <div class="action-bar">
      <div style="display:flex;align-items:center;gap:12px">
        <button type="submit" class="danger" onclick="return confirm('彻底删除选中的文件？磁盘文件也会被清空，绝对不可恢复！')">批量彻底删除</button>
        <span id="selectedCount" class="muted" style="font-weight:bold;color:#dc2626"></span>
      </div>
    </div>

    <table>
      <tr>
        <th style="width:30px"><input type="checkbox" onclick="toggleAll(this)"></th>
        <th>编码</th><th>标题</th><th>原文件名</th><th>删除时间</th><th>操作</th>
      </tr>
      {% for r in rows %}
      <tr>
        <td><input type="checkbox" name="codes" value="{{ r.code }}" class="row-checkbox" onclick="updateCount()"></td>
        <td><code>{{ r.code }}</code></td>
        <td>{{ r.title }}</td>
        <td>{{ r.orig_name }}</td>
        <td class="muted">{{ r.deleted_at or r.created_at }}</td>
        <td style="white-space:nowrap">
          <form method="post" action="/restore/{{ r.code }}" style="display:inline">
            <button class="green" style="padding:2px 8px;font-size:12px">恢复</button>
          </form>
          <button type="button" class="danger" style="padding:2px 8px;font-size:12px;margin-left:8px"
                  onclick="if(confirm('彻底删除 {{ r.code }}？不可恢复！')) { let f = document.createElement('form'); f.method='POST'; f.action='/destroy/{{ r.code }}'; document.body.appendChild(f); f.submit(); }">彻底删除</button>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="muted" style="text-align:center;padding:24px">回收站是空的。</td></tr>
      {% endfor %}
    </table>
  </form>
</div>
</body></html>
"""

MSG_TMPL = """
<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>{{ title }}</title>
<style>""" + BASE_CSS + """
.card{max-width:560px;margin:40px auto}
</style></head><body>
<div class="card">
  <h2 style="margin:0 0 12px;font-size:18px;color:{{ 'red' if status >= 400 else '#2563eb' }}">{{ title }}</h2>
  <p style="font-size:14px">{{ msg }}</p>
  <p style="margin-top:24px"><a href="javascript:history.back()">← 返回上一页</a> | <a href="/">返回首页</a></p>
</div>
</body></html>
"""

def msg_page(title, msg, status=200):
    return render_template_string(MSG_TMPL, title=title, msg=msg, status=status), status

# ---------- 路由：首页 ----------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    folder = request.args.get("folder", "").strip()
    curr_fid = int(folder) if folder.isdigit() else None
    
    conn = get_db()
    try:
        breadcrumbs = get_breadcrumbs(conn, curr_fid)
        folder_tree = get_folder_tree(conn)
        subfolders = conn.execute("SELECT id, name FROM folders WHERE parent_id IS ? ORDER BY name", (curr_fid,)).fetchall()

        if q:
            hit = conn.execute("SELECT code FROM documents WHERE code = ? COLLATE NOCASE AND is_deleted = 0", (q,)).fetchone()
            if hit:
                return redirect(url_for("detail", code=hit["code"]))
            like = f"%{q}%"
            sql = """SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id
                     WHERE d.is_deleted = 0 AND (d.code LIKE ? OR d.title LIKE ? OR d.project LIKE ? OR d.tags LIKE ?) ORDER BY d.id DESC"""
            rows = conn.execute(sql, (like, like, like, like)).fetchall()
        else:
            sql = """SELECT d.*, f.name AS folder_name FROM documents d LEFT JOIN folders f ON d.folder_id = f.id
                     WHERE d.folder_id IS ? AND d.is_deleted = 0 ORDER BY d.id DESC"""
            rows = conn.execute(sql, (curr_fid,)).fetchall()
    finally:
        conn.close()
        
    return render_template_string(LIST_TMPL, rows=rows, q=q, folder=folder,
                                  breadcrumbs=breadcrumbs, subfolders=subfolders, folder_tree=folder_tree)

# ---------- 路由：上传（单文件） ----------
@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return msg_page("上传失败", "没有选择文件。", 400)

    code = request.form.get("code", "").strip()
    if not code:
        return msg_page("上传失败", "编码不能为空。", 400)

    title = request.form.get("title", "").strip() or os.path.splitext(f.filename)[0]
    project = request.form.get("project", "").strip()
    tags = request.form.get("tags", "").strip()
    ext = safe_ext(f.filename)
    fid = request.form.get("folder_id", "").strip()
    fid = int(fid) if fid.isdigit() else None

    conn = get_db()
    dest_path = None
    try:
        dup = conn.execute("SELECT code, is_deleted FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if dup:
            if dup["is_deleted"] == 1:
                return msg_page("编码已存在", f'编码 <b>{dup["code"]}</b> 在回收站中。请先 <a href="/trash">去回收站</a> 彻底删除或恢复它。', 409)
            return msg_page("编码已存在", f'编码 <b>{dup["code"]}</b> 已存在，请换一个。', 409)

        base = safe_filename(code)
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
                out.write(chunk)
                h.update(chunk)
                size += len(chunk)

        conn.execute(
            "INSERT INTO documents (code,title,project,tags,orig_name,"
            "storage_name,mime,size,sha256,created_at,folder_id,is_deleted) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,0)",
            (code, title, project, tags, f.filename, storage_name,
             f.mimetype, size, h.hexdigest(),
             datetime.datetime.now().isoformat(timespec="seconds"), fid)
        )
        conn.commit()
    except Exception as e:
        if dest_path and os.path.exists(dest_path): os.remove(dest_path)
        return msg_page("上传失败", f"系统错误：{str(e)}", 500)
    finally:
        conn.close()

    return redirect(url_for("detail", code=code))

# ---------- 路由：批量上传 ----------
@app.route("/batch_upload", methods=["POST"])
def batch_upload():
    files = request.files.getlist('files')
    if not files or files[0].filename == '':
        return msg_page("上传失败", "没有选择文件。", 400)
        
    code_tmpl = request.form.get("code_tmpl", "").strip()
    if not code_tmpl:
        return msg_page("上传失败", "编码模板不能为空。", 400)
        
    project = request.form.get("project", "").strip()
    tags = request.form.get("tags", "").strip()
    fid_str = request.form.get("folder_id", "").strip()
    fid = int(fid_str) if fid_str.isdigit() else None
    
    conn = get_db()
    folder_name = ""
    if fid:
        frow = conn.execute("SELECT name FROM folders WHERE id = ?", (fid,)).fetchone()
        if frow: folder_name = frow["name"]
        
    success_count = 0
    fail_msgs = []
    
    try:
        for f in files:
            if not f or not f.filename:
                continue
            ext = safe_ext(f.filename)
            code = generate_auto_code(conn, code_tmpl, folder_name)
            title = os.path.splitext(f.filename)[0]
            
            base = safe_filename(code)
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
                    out.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
                    
            try:
                conn.execute(
                    "INSERT INTO documents (code,title,project,tags,orig_name,"
                    "storage_name,mime,size,sha256,created_at,folder_id,is_deleted) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,0)",
                    (code, title, project, tags, f.filename, storage_name,
                     f.mimetype, size, h.hexdigest(),
                     datetime.datetime.now().isoformat(timespec="seconds"), fid)
                )
                conn.commit()
                success_count += 1
            except Exception as e:
                if os.path.exists(dest_path): os.remove(dest_path)
                fail_msgs.append(f"{f.filename}: {str(e)}")
    finally:
        conn.close()
        
    if fail_msgs:
        msg = f"成功上传 {success_count} 个文件，失败 {len(fail_msgs)} 个：<br><br>" + "<br>".join(fail_msgs)
        return msg_page("部分上传失败", msg, 400)
        
    return redirect(url_for("index", folder=fid_str or None))

# ---------- 路由：详情与操作 ----------
def _fetch_active(code):
    conn = get_db()
    try:
        row = conn.execute("""
            SELECT d.*, f.name AS folder_name FROM documents d
            LEFT JOIN folders f ON d.folder_id = f.id
            WHERE d.code = ? COLLATE NOCASE
        """, (code,)).fetchone()
    finally:
        conn.close()
    if not row: abort(404)
    return row

@app.route("/d/<path:code>")
def detail(code):
    row = _fetch_active(code)
    conn = get_db()
    try:
        folder_tree = get_folder_tree(conn)
    finally:
        conn.close()
    return render_template_string(DETAIL_TMPL, row=row, folder_tree=folder_tree)

@app.route("/preview/<path:code>")
def preview(code):
    row = _fetch_active(code)
    return send_file(os.path.join(FILES_DIR, row["storage_name"]))

@app.route("/download/<path:code>")
def download(code):
    row = _fetch_active(code)
    return send_file(os.path.join(FILES_DIR, row["storage_name"]),
                     as_attachment=True, download_name=row["orig_name"])

@app.route("/move/<path:code>", methods=["POST"])
def move_doc(code):
    row = _fetch_active(code)
    fid = request.form.get("folder_id", "").strip()
    conn = get_db()
    try:
        conn.execute("UPDATE documents SET folder_id = ? WHERE id = ?",
                     (int(fid) if fid.isdigit() else None, row["id"]))
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("detail", code=row["code"]))

@app.route("/delete/<path:code>", methods=["POST"])
def delete_doc(code):
    conn = get_db()
    try:
        conn.execute("UPDATE documents SET is_deleted = 1 WHERE code = ? COLLATE NOCASE", (code,))
        conn.commit()
    finally:
        conn.close()
    back = request.form.get("folder", "")
    return redirect(url_for("index", folder=back or None))

@app.route("/batch_delete", methods=["POST"])
def batch_delete():
    codes = request.form.getlist("codes")
    back = request.form.get("folder", "")
    if not codes:
        return redirect(url_for("index", folder=back or None))
        
    conn = get_db()
    try:
        placeholders = ','.join('?' * len(codes))
        conn.execute(f"UPDATE documents SET is_deleted = 1 WHERE code IN ({placeholders})", codes)
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("index", folder=back or None))

@app.route("/trash")
def trash():
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM documents WHERE is_deleted = 1 ORDER BY id DESC").fetchall()
    finally:
        conn.close()
    return render_template_string(TRASH_TMPL, rows=rows)

@app.route("/restore/<path:code>", methods=["POST"])
def restore_doc(code):
    conn = get_db()
    try:
        conn.execute("UPDATE documents SET is_deleted = 0 WHERE code = ? COLLATE NOCASE", (code,))
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("trash"))

@app.route("/destroy/<path:code>", methods=["POST"])
def destroy_doc(code):
    conn = get_db()
    try:
        row = conn.execute("SELECT storage_name FROM documents WHERE code = ? COLLATE NOCASE", (code,)).fetchone()
        if row:
            conn.execute("DELETE FROM documents WHERE code = ? COLLATE NOCASE", (code,))
            conn.commit()
            p = os.path.join(FILES_DIR, row["storage_name"])
            if os.path.exists(p):
                os.remove(p)
    finally:
        conn.close()
    return redirect(url_for("trash"))

@app.route("/batch_destroy", methods=["POST"])
def batch_destroy():
    codes = request.form.getlist("codes")
    if not codes:
        return redirect(url_for("trash"))
        
    conn = get_db()
    try:
        placeholders = ','.join('?' * len(codes))
        rows = conn.execute(f"SELECT storage_name FROM documents WHERE code IN ({placeholders})", codes).fetchall()
        conn.execute(f"DELETE FROM documents WHERE code IN ({placeholders})", codes)
        conn.commit()
        for r in rows:
            p = os.path.join(FILES_DIR, r["storage_name"])
            if os.path.exists(p):
                os.remove(p)
    finally:
        conn.close()
    return redirect(url_for("trash"))

# ---------- 路由：文件夹管理 ----------
@app.route("/folders/new", methods=["POST"])
def folder_new():
    name = request.form.get("name", "").strip()
    parent_id = request.form.get("parent_id", "").strip()
    pid = int(parent_id) if parent_id.isdigit() else None
    
    if name:
        conn = get_db()
        try:
            conn.execute("INSERT INTO folders (name, parent_id, created_at) VALUES (?,?,?)",
                         (name, pid, datetime.datetime.now().isoformat(timespec="seconds")))
            conn.commit()
        except sqlite3.IntegrityError:
            return msg_page("新建失败", f"当前目录下已经存在名为 <b>{name}</b> 的文件夹了，请换个名字。", 400)
        finally:
            conn.close()
    return redirect(url_for("index", folder=parent_id or None))

# ---------- 全局错误捕获 ----------
@app.errorhandler(404)
def not_found(e):
    return msg_page("404 找不到页面", "你访问的编码或文件夹不存在，可能已被删除。", 404)

@app.errorhandler(500)
def server_error(e):
    return msg_page("500 系统内部错误", "服务器开小差了。请查看黑窗口的报错日志。", 500)

# ---------- 启动 ----------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)