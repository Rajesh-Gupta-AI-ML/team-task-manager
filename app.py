from flask import Flask, request, jsonify, session, redirect, url_for
from functools import wraps
import sqlite3, hashlib, os

app = Flask(__name__)
app.secret_key = "supersecretkey123"
DB = "tasks.db"

# ─── Database Setup ────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT DEFAULT 'member'
            );
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                owner_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                assignee_id INTEGER,
                project_id INTEGER,
                due_date TEXT
            );
        """)
        # Create default admin
        pw = hashlib.sha256("admin123".encode()).hexdigest()
        try:
            db.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                       ("admin", pw, "admin"))
            db.commit()
        except:
            pass

# ─── Auth Helpers ──────────────────────────────────────────────────────────────

def hash_pw(pw): return hashlib.sha256(pw.encode()).hexdigest()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/")
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify({"error": "Admin only"}), 403
        return f(*args, **kwargs)
    return decorated

# ─── Auth Routes ───────────────────────────────────────────────────────────────

@app.route("/api/signup", methods=["POST"])
def signup():
    d = request.json
    try:
        with get_db() as db:
            db.execute("INSERT INTO users (username, password) VALUES (?,?)",
                       (d["username"], hash_pw(d["password"])))
            db.commit()
        return jsonify({"msg": "Account created! Login now."})
    except:
        return jsonify({"error": "Username already exists"}), 400

@app.route("/api/login", methods=["POST"])
def login():
    d = request.json
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE username=? AND password=?",
                          (d["username"], hash_pw(d["password"]))).fetchone()
    if user:
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        return jsonify({"msg": "ok", "role": user["role"], "username": user["username"]})
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/api/logout")
def logout():
    session.clear()
    return jsonify({"msg": "Logged out"})

@app.route("/api/me")
def me():
    if "user_id" not in session:
        return jsonify({"logged_in": False})
    return jsonify({"logged_in": True, "username": session["username"], "role": session["role"]})

# ─── Project Routes ────────────────────────────────────────────────────────────

@app.route("/api/projects", methods=["GET"])
@login_required
def get_projects():
    with get_db() as db:
        projects = db.execute("SELECT * FROM projects").fetchall()
    return jsonify([dict(p) for p in projects])

@app.route("/api/projects", methods=["POST"])
@login_required
def create_project():
    if session.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    d = request.json
    with get_db() as db:
        db.execute("INSERT INTO projects (name, owner_id) VALUES (?,?)",
                   (d["name"], session["user_id"]))
        db.commit()
    return jsonify({"msg": "Project created"})

@app.route("/api/projects/<int:pid>", methods=["DELETE"])
@login_required
def delete_project(pid):
    if session.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    with get_db() as db:
        db.execute("DELETE FROM tasks WHERE project_id=?", (pid,))
        db.execute("DELETE FROM projects WHERE id=?", (pid,))
        db.commit()
    return jsonify({"msg": "Deleted"})

# ─── Task Routes ───────────────────────────────────────────────────────────────

@app.route("/api/tasks", methods=["GET"])
@login_required
def get_tasks():
    with get_db() as db:
        tasks = db.execute("""
            SELECT t.*, u.username as assignee_name, p.name as project_name
            FROM tasks t
            LEFT JOIN users u ON t.assignee_id = u.id
            LEFT JOIN projects p ON t.project_id = p.id
        """).fetchall()
    return jsonify([dict(t) for t in tasks])

@app.route("/api/tasks", methods=["POST"])
@login_required
def create_task():
    if session.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    d = request.json
    with get_db() as db:
        db.execute("INSERT INTO tasks (title, assignee_id, project_id, due_date) VALUES (?,?,?,?)",
                   (d["title"], d.get("assignee_id"), d.get("project_id"), d.get("due_date")))
        db.commit()
    return jsonify({"msg": "Task created"})

@app.route("/api/tasks/<int:tid>", methods=["PATCH"])
@login_required
def update_task(tid):
    d = request.json
    with get_db() as db:
        task = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if not task:
            return jsonify({"error": "Not found"}), 404
        # Members can only update status of their own tasks
        if session.get("role") != "admin" and task["assignee_id"] != session["user_id"]:
            return jsonify({"error": "Not your task"}), 403
        if "status" in d:
            db.execute("UPDATE tasks SET status=? WHERE id=?", (d["status"], tid))
        if session.get("role") == "admin" and "title" in d:
            db.execute("UPDATE tasks SET title=? WHERE id=?", (d["title"], tid))
        db.commit()
    return jsonify({"msg": "Updated"})

@app.route("/api/tasks/<int:tid>", methods=["DELETE"])
@login_required
def delete_task(tid):
    if session.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    with get_db() as db:
        db.execute("DELETE FROM tasks WHERE id=?", (tid,))
        db.commit()
    return jsonify({"msg": "Deleted"})

@app.route("/api/users", methods=["GET"])
@login_required
def get_users():
    with get_db() as db:
        users = db.execute("SELECT id, username, role FROM users").fetchall()
    return jsonify([dict(u) for u in users])

# ─── Dashboard Stats ───────────────────────────────────────────────────────────

@app.route("/api/stats")
@login_required
def stats():
    with get_db() as db:
        total = db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        done = db.execute("SELECT COUNT(*) FROM tasks WHERE status='done'").fetchone()[0]
        pending = db.execute("SELECT COUNT(*) FROM tasks WHERE status='pending'").fetchone()[0]
        inprog = db.execute("SELECT COUNT(*) FROM tasks WHERE status='in_progress'").fetchone()[0]
    return jsonify({"total": total, "done": done, "pending": pending, "in_progress": inprog})

# ─── Frontend (Single HTML Page) ───────────────────────────────────────────────

@app.route("/")
def index():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Team Task Manager</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
  .hidden{display:none!important}
  /* Auth */
  #auth-screen{display:flex;align-items:center;justify-content:center;min-height:100vh;background:linear-gradient(135deg,#0f172a,#1e3a5f)}
  .auth-box{background:#1e293b;border-radius:16px;padding:40px;width:360px;box-shadow:0 20px 60px rgba(0,0,0,.5)}
  .auth-box h1{font-size:24px;font-weight:700;margin-bottom:6px;color:#38bdf8}
  .auth-box p{color:#94a3b8;margin-bottom:24px;font-size:14px}
  .tabs{display:flex;margin-bottom:24px;border-radius:8px;overflow:hidden;border:1px solid #334155}
  .tab{flex:1;padding:10px;background:#0f172a;border:none;color:#94a3b8;cursor:pointer;font-size:14px}
  .tab.active{background:#38bdf8;color:#0f172a;font-weight:600}
  input,select{width:100%;padding:10px 14px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:14px;margin-bottom:12px}
  input:focus,select:focus{outline:none;border-color:#38bdf8}
  .btn{width:100%;padding:11px;border-radius:8px;border:none;background:#38bdf8;color:#0f172a;font-weight:700;cursor:pointer;font-size:15px}
  .btn:hover{background:#7dd3fc}
  .msg{padding:10px;border-radius:8px;font-size:13px;margin-top:10px;text-align:center}
  .msg.err{background:#450a0a;color:#f87171}
  .msg.ok{background:#052e16;color:#4ade80}
  /* App */
  #app-screen{display:none;flex-direction:column;min-height:100vh}
  header{background:#1e293b;padding:16px 24px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #334155}
  header h2{font-size:18px;color:#38bdf8;font-weight:700}
  .header-right{display:flex;align-items:center;gap:12px}
  .user-badge{background:#0f172a;padding:6px 14px;border-radius:20px;font-size:13px}
  .role-badge{background:#1d4ed8;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700;text-transform:uppercase}
  .role-badge.admin{background:#7c3aed}
  .logout-btn{padding:7px 16px;border-radius:8px;border:1px solid #334155;background:transparent;color:#94a3b8;cursor:pointer;font-size:13px}
  .logout-btn:hover{color:#f87171;border-color:#f87171}
  main{padding:24px;max-width:1100px;margin:0 auto;width:100%}
  /* Stats */
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:28px}
  .stat-card{background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155}
  .stat-card .num{font-size:36px;font-weight:800;color:#38bdf8}
  .stat-card .label{color:#94a3b8;font-size:13px;margin-top:4px}
  /* Panels */
  .panels{display:grid;grid-template-columns:1fr 1fr;gap:20px}
  .panel{background:#1e293b;border-radius:12px;border:1px solid #334155;overflow:hidden}
  .panel-header{padding:16px 20px;border-bottom:1px solid #334155;display:flex;align-items:center;justify-content:space-between}
  .panel-header h3{font-size:15px;font-weight:600}
  .panel-body{padding:16px 20px}
  .sm-btn{padding:6px 14px;border-radius:7px;border:none;background:#0ea5e9;color:#fff;font-weight:600;cursor:pointer;font-size:13px}
  .sm-btn:hover{background:#38bdf8;color:#0f172a}
  .sm-btn.red{background:#dc2626}
  .sm-btn.red:hover{background:#f87171;color:#0f172a}
  .sm-btn.green{background:#16a34a}
  .form-row{margin-bottom:10px}
  .form-row label{display:block;font-size:12px;color:#94a3b8;margin-bottom:4px}
  .form-row input,.form-row select{margin-bottom:0}
  /* Lists */
  .list-item{background:#0f172a;border-radius:8px;padding:12px 14px;margin-bottom:8px;display:flex;align-items:center;justify-content:space-between;border:1px solid #1e293b}
  .list-item .title{font-size:14px;font-weight:500}
  .list-item .meta{font-size:12px;color:#64748b;margin-top:2px}
  .badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700;text-transform:uppercase}
  .badge.pending{background:#78350f;color:#fbbf24}
  .badge.in_progress{background:#1e3a5f;color:#38bdf8}
  .badge.done{background:#052e16;color:#4ade80}
  .actions{display:flex;gap:6px}
  @media(max-width:700px){.stats{grid-template-columns:1fr 1fr}.panels{grid-template-columns:1fr}}
</style>
</head>
<body>

<!-- AUTH SCREEN -->
<div id="auth-screen">
  <div class="auth-box">
    <h1>🗂 Task Manager</h1>
    <p>Team collaboration made simple</p>
    <div class="tabs">
      <button class="tab active" onclick="switchTab('login')">Login</button>
      <button class="tab" onclick="switchTab('signup')">Sign Up</button>
    </div>
    <div id="login-form">
      <input type="text" id="l-user" placeholder="Username">
      <input type="password" id="l-pass" placeholder="Password">
      <button class="btn" onclick="doLogin()">Login</button>
      <p style="color:#64748b;font-size:12px;margin-top:10px;text-align:center">Default admin: admin / admin123</p>
    </div>
    <div id="signup-form" class="hidden">
      <input type="text" id="s-user" placeholder="Username">
      <input type="password" id="s-pass" placeholder="Password">
      <button class="btn" onclick="doSignup()">Create Account</button>
    </div>
    <div id="auth-msg"></div>
  </div>
</div>

<!-- APP SCREEN -->
<div id="app-screen">
  <header>
    <h2>🗂 Team Task Manager</h2>
    <div class="header-right">
      <span class="user-badge">👤 <span id="hdr-user"></span></span>
      <span class="role-badge" id="hdr-role"></span>
      <button class="logout-btn" onclick="doLogout()">Logout</button>
    </div>
  </header>
  <main>
    <!-- Stats -->
    <div class="stats">
      <div class="stat-card"><div class="num" id="st-total">0</div><div class="label">Total Tasks</div></div>
      <div class="stat-card"><div class="num" id="st-pending" style="color:#fbbf24">0</div><div class="label">Pending</div></div>
      <div class="stat-card"><div class="num" id="st-inprog" style="color:#38bdf8">0</div><div class="label">In Progress</div></div>
      <div class="stat-card"><div class="num" id="st-done" style="color:#4ade80">0</div><div class="label">Done</div></div>
    </div>
    <div class="panels">
      <!-- Projects -->
      <div class="panel">
        <div class="panel-header">
          <h3>📁 Projects</h3>
          <button class="sm-btn" id="add-proj-btn" onclick="showAddProject()">+ New</button>
        </div>
        <div class="panel-body">
          <div id="add-proj-form" class="hidden" style="margin-bottom:14px">
            <div class="form-row"><label>Project Name</label><input type="text" id="proj-name" placeholder="e.g. Website Redesign"></div>
            <button class="sm-btn" onclick="createProject()">Create</button>
          </div>
          <div id="projects-list"></div>
        </div>
      </div>
      <!-- Tasks -->
      <div class="panel">
        <div class="panel-header">
          <h3>✅ Tasks</h3>
          <button class="sm-btn" id="add-task-btn" onclick="showAddTask()">+ New</button>
        </div>
        <div class="panel-body">
          <div id="add-task-form" class="hidden" style="margin-bottom:14px">
            <div class="form-row"><label>Task Title</label><input type="text" id="task-title" placeholder="e.g. Design homepage"></div>
            <div class="form-row"><label>Assign To</label><select id="task-assignee"></select></div>
            <div class="form-row"><label>Project</label><select id="task-project"></select></div>
            <div class="form-row"><label>Due Date</label><input type="date" id="task-due"></div>
            <button class="sm-btn" onclick="createTask()">Create Task</button>
          </div>
          <div id="tasks-list"></div>
        </div>
      </div>
    </div>
  </main>
</div>

<script>
let currentUser = null;

// ── Auth ──────────────────────────────────────────────────────────────────────
function switchTab(t) {
  document.getElementById('login-form').classList.toggle('hidden', t!=='login');
  document.getElementById('signup-form').classList.toggle('hidden', t!=='signup');
  document.querySelectorAll('.tab').forEach((el,i)=>el.classList.toggle('active',(i===0&&t==='login')||(i===1&&t==='signup')));
}

function showMsg(msg, isErr=false) {
  const el = document.getElementById('auth-msg');
  el.className = 'msg ' + (isErr ? 'err' : 'ok');
  el.textContent = msg;
}

async function doLogin() {
  const r = await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:document.getElementById('l-user').value,password:document.getElementById('l-pass').value})});
  const d = await r.json();
  if(d.error) return showMsg(d.error, true);
  currentUser = d;
  enterApp(d);
}

async function doSignup() {
  const r = await fetch('/api/signup',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:document.getElementById('s-user').value,password:document.getElementById('s-pass').value})});
  const d = await r.json();
  if(d.error) return showMsg(d.error, true);
  showMsg(d.msg);
  switchTab('login');
}

async function doLogout() {
  await fetch('/api/logout');
  document.getElementById('auth-screen').style.display='flex';
  document.getElementById('app-screen').style.display='none';
  currentUser = null;
}

function enterApp(user) {
  document.getElementById('auth-screen').style.display='none';
  document.getElementById('app-screen').style.display='flex';
  document.getElementById('hdr-user').textContent = user.username;
  const rb = document.getElementById('hdr-role');
  rb.textContent = user.role; rb.className = 'role-badge ' + user.role;
  // Show/hide admin controls
  const adminOnly = ['add-proj-btn','add-task-btn'];
  adminOnly.forEach(id => document.getElementById(id).classList.toggle('hidden', user.role!=='admin'));
  loadAll();
}

// ── Load Data ────────────────────────────────────────────────────────────────
async function loadAll() { await Promise.all([loadStats(), loadProjects(), loadTasks(), loadUsers()]); }

async function loadStats() {
  const d = await fetch('/api/stats').then(r=>r.json());
  document.getElementById('st-total').textContent = d.total;
  document.getElementById('st-pending').textContent = d.pending;
  document.getElementById('st-inprog').textContent = d.in_progress;
  document.getElementById('st-done').textContent = d.done;
}

async function loadProjects() {
  const list = await fetch('/api/projects').then(r=>r.json());
  const el = document.getElementById('projects-list');
  el.innerHTML = list.length ? '' : '<p style="color:#64748b;font-size:13px">No projects yet.</p>';
  list.forEach(p => {
    const div = document.createElement('div'); div.className='list-item';
    div.innerHTML = `<div><div class="title">📁 ${p.name}</div><div class="meta">ID: ${p.id}</div></div>
      ${currentUser.role==='admin' ? `<button class="sm-btn red" onclick="deleteProject(${p.id})">🗑</button>` : ''}`;
    el.appendChild(div);
  });
}

let allUsers = [];
async function loadUsers() {
  allUsers = await fetch('/api/users').then(r=>r.json());
  const as = document.getElementById('task-assignee');
  if(!as) return;
  as.innerHTML = '<option value="">Unassigned</option>';
  allUsers.forEach(u => as.innerHTML += `<option value="${u.id}">${u.username} (${u.role})</option>`);
}

async function loadTasks() {
  const list = await fetch('/api/tasks').then(r=>r.json());
  const el = document.getElementById('tasks-list');
  const projects = await fetch('/api/projects').then(r=>r.json());
  // Populate project select
  const ps = document.getElementById('task-project');
  if(ps){ ps.innerHTML='<option value="">No Project</option>'; projects.forEach(p=>ps.innerHTML+=`<option value="${p.id}">${p.name}</option>`); }
  el.innerHTML = list.length ? '' : '<p style="color:#64748b;font-size:13px">No tasks yet.</p>';
  list.forEach(t => {
    const div = document.createElement('div'); div.className='list-item';
    const due = t.due_date ? `Due: ${t.due_date}` : '';
    const proj = t.project_name ? `📁 ${t.project_name}` : '';
    const isMyTask = t.assignee_id == currentUser?.id || currentUser?.role==='admin';
    div.innerHTML = `
      <div style="flex:1;min-width:0">
        <div class="title" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">✅ ${t.title}</div>
        <div class="meta">${t.assignee_name||'Unassigned'} ${proj} ${due}</div>
      </div>
      <div class="actions">
        <span class="badge ${t.status}">${t.status.replace('_',' ')}</span>
        ${isMyTask ? `<select onchange="updateStatus(${t.id},this.value)" style="padding:4px 8px;width:auto;margin:0;font-size:12px">
          <option ${t.status==='pending'?'selected':''} value="pending">Pending</option>
          <option ${t.status==='in_progress'?'selected':''} value="in_progress">In Progress</option>
          <option ${t.status==='done'?'selected':''} value="done">Done</option>
        </select>` : ''}
        ${currentUser.role==='admin' ? `<button class="sm-btn red" onclick="deleteTask(${t.id})">🗑</button>` : ''}
      </div>`;
    el.appendChild(div);
  });
}

// ── Actions ──────────────────────────────────────────────────────────────────
function showAddProject() { document.getElementById('add-proj-form').classList.toggle('hidden'); }
function showAddTask() { document.getElementById('add-task-form').classList.toggle('hidden'); loadUsers(); }

async function createProject() {
  const name = document.getElementById('proj-name').value.trim();
  if(!name) return alert('Enter project name');
  await fetch('/api/projects',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});
  document.getElementById('proj-name').value='';
  document.getElementById('add-proj-form').classList.add('hidden');
  loadAll();
}

async function deleteProject(id) {
  if(!confirm('Delete project and all its tasks?')) return;
  await fetch('/api/projects/'+id,{method:'DELETE'});
  loadAll();
}

async function createTask() {
  const title = document.getElementById('task-title').value.trim();
  if(!title) return alert('Enter task title');
  const assignee_id = document.getElementById('task-assignee').value || null;
  const project_id = document.getElementById('task-project').value || null;
  const due_date = document.getElementById('task-due').value || null;
  await fetch('/api/tasks',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({title,assignee_id,project_id,due_date})});
  document.getElementById('task-title').value='';
  document.getElementById('add-task-form').classList.add('hidden');
  loadAll();
}

async function updateStatus(id, status) {
  await fetch('/api/tasks/'+id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({status})});
  loadAll();
}

async function deleteTask(id) {
  if(!confirm('Delete task?')) return;
  await fetch('/api/tasks/'+id,{method:'DELETE'});
  loadAll();
}

// Auto-login check on load
fetch('/api/me').then(r=>r.json()).then(d=>{ if(d.logged_in){ currentUser=d; enterApp(d); } });
</script>
</body>
</html>"""

if __name__ == "__main__":
    init_db()
    print("=" * 50)
    print("  Team Task Manager Running!")
    print("  Open: http://localhost:5000")
    print("  Default Admin → user: admin, pass: admin123")
    print("=" * 50)
    app.run(debug=True, port=5000)
