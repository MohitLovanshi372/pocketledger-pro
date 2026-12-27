"""PocketLedger Pro — a local, multi-account personal finance tracker."""
import csv
import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import time
from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path
from contextlib import contextmanager
from html import escape

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("LEDGER_DB", ROOT / "pocketledger.db"))
SECURE_COOKIE = os.getenv("LEDGER_HTTPS") == "1"
COOKIE = "pocketledger_session"
AGE = 60 * 60 * 8
CATEGORIES = {"Income": ("Salary", "Freelance", "Other income"),
              "Expense": ("Food", "Travel", "Shopping", "Bills", "Education", "Health", "Entertainment", "Other expense")}
app = FastAPI(title="PocketLedger Pro", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@contextmanager
def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password TEXT NOT NULL, mpin TEXT NOT NULL, recovery_id TEXT NOT NULL UNIQUE,
            recovery_key TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            csrf TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts (
            bucket TEXT NOT NULL, ts INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS attempt_bucket ON attempts(bucket,ts);
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            day TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('Income','Expense')),
            category TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), note TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS tx_user_day ON transactions(user_id,day);
        CREATE TABLE IF NOT EXISTS budgets (
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, month TEXT NOT NULL,
            amount INTEGER NOT NULL CHECK(amount>0), PRIMARY KEY(user_id,month));
        """)


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(value):
    salt = secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(value.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


def verify(stored, value):
    try:
        if len(value) > 128:
            return False
        salt, digest = stored.split("$")
        actual = hashlib.scrypt(value.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()
        return hmac.compare_digest(actual, digest)
    except (TypeError, ValueError, AttributeError):
        return False


DUMMY = password_hash(secrets.token_hex(24))


def issue_session(uid=None):
    raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with db() as con:
        con.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
        con.execute("INSERT INTO sessions VALUES (?,?,?,?)", (sha(raw), uid, csrf, int(time.time()) + AGE))
    return raw, csrf


def get_session(request):
    token = request.cookies.get(COOKIE, "")
    if not token or len(token) > 128:
        return None
    with db() as con:
        return con.execute("""SELECT s.*,u.name,u.email,u.recovery_id FROM sessions s
            LEFT JOIN users u ON u.id=s.user_id WHERE token=? AND expires>?""",
            (sha(token), int(time.time()))).fetchone()


def attach(response, token):
    response.set_cookie(COOKIE, token, max_age=AGE, httponly=True, secure=SECURE_COOKIE,
                        samesite="strict", path="/")
    return response


def redirect(path="/"):
    return RedirectResponse(path, status_code=303)


def field(form, name, default=""):
    value = form.get(name, default)
    return value if isinstance(value, str) else default


def valid_password(value):
    return 10 <= len(value) <= 128


def valid_mpin(value):
    return bool(re.fullmatch(r"[0-9]{6}", value)) and value not in ("000000", "123456", "111111")


def limited(req, action, identity):
    """Persistent sliding window: 5 per account and 30 per local client in 10 minutes."""
    now = int(time.time())
    addr = req.client.host if req.client else "local"
    buckets = (action + ":id:" + sha(identity.lower()), action + ":ip:" + sha(addr))
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM attempts WHERE ts<?", (now - 600,))
        for bucket, limit in zip(buckets, (5, 30)):
            if con.execute("SELECT count(*) FROM attempts WHERE bucket=?", (bucket,)).fetchone()[0] >= limit:
                return True
        con.executemany("INSERT INTO attempts VALUES (?,?)", ((x, now) for x in buckets))
    return False


def clear_attempts(action, identity):
    with db() as con:
        con.execute("DELETE FROM attempts WHERE bucket=?", (action + ":id:" + sha(identity.lower()),))


def esc(v):
    return escape(str(v), quote=True)


def money(n):
    return f"₹{Decimal(n)/100:,.2f}"


def amount(value, allow_zero=False):
    try:
        n = Decimal(value)
        if not n.is_finite() or n < 0 or n > 100000000 or (not allow_zero and n == 0) or n != n.quantize(Decimal(".01")):
            raise ValueError
        return int(n * 100)
    except (InvalidOperation, ValueError):
        raise ValueError("Use a valid amount with up to two decimal places.")


def month_value(value):
    if re.fullmatch(r"\d{4}-\d{2}", value or ""):
        try:
            d = date.fromisoformat(value + "-01")
            if d.year >= 1900:
                return d.isoformat()[:7]
        except ValueError:
            pass
    return date.today().strftime("%Y-%m")


def csrf_input(csrf):
    return f'<input type="hidden" name="csrf" value="{esc(csrf)}">'


def page(title, body, extra=""):
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light">
    <title>{esc(title)} · PocketLedger</title><link rel="stylesheet" href="/static/style.css"></head>
    <body class="{extra}">{body}<script src="/static/app.js" defer></script></body></html>""")


def alert(message, error=True):
    return f'<div class="alert {"error" if error else "success"}" role="status">{esc(message)}</div>' if message else ""


def input_field(label, name, type_="text", placeholder="", extra=""):
    return f'<label>{esc(label)}<input name="{esc(name)}" type="{type_}" placeholder="{esc(placeholder)}" {extra} required></label>'


def auth_view(mode, csrf, message="", recovery=None):
    headings = {"login": ("Welcome back", "Sign in to manage your money."),
                "register": ("Create your account", "Build better spending habits."),
                "recover": ("Reset your access", "Use the private recovery details saved during registration.")}
    title, subtitle = headings[mode]
    token = csrf_input(csrf)
    email = input_field("Email address", "email", "email", "you@example.com", 'autocomplete="username" maxlength="254"')
    pw = input_field("Password", "password", "password", "At least 10 characters", 'autocomplete="new-password" minlength="10" maxlength="128"')
    pin = input_field("6-digit MPIN", "mpin", "password", "••••••", 'inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off"')
    if recovery:
        rid, key = recovery
        content = f'''<h1>Save your recovery details</h1><p class="muted">Your account is ready. Store both values privately.
        The recovery key is shown only once.</p><div class="recovery"><span>8-digit recovery ID</span><strong>{esc(rid)}</strong>
        <span>Private recovery key</span><code>{esc(key)}</code></div>
        <a class="btn full" href="/login">Continue to sign in</a>'''
    elif mode == "login":
        content = f'''<h1>{title}</h1><p class="muted">{subtitle}</p>{alert(message)}
        <form method="post" action="/login">{token}{email}
        <label>Sign in using<select name="method" id="login-method"><option value="password">Password</option><option value="mpin">6-digit MPIN</option></select></label>
        <label for="credential" id="credential-label">Password</label><input type="password" id="credential" name="credential" autocomplete="current-password" maxlength="128" required placeholder="Enter your password">
        <button class="btn full" type="submit">Sign in</button></form>
        <p class="auth-links"><a href="/recover">Forgot password or MPIN?</a><a href="/register">Create account</a></p>'''
    elif mode == "register":
        content = f'''<h1>{title}</h1><p class="muted">{subtitle}</p>{alert(message)}<form method="post" action="/register">{token}
        {input_field("Full name","name",placeholder="Mohit Lovanshi",extra='maxlength="60" autocomplete="name"')}{email}{pw}
        {input_field("Confirm password","confirm","password","Repeat password",'autocomplete="new-password" maxlength="128"')}{pin}
        {input_field("Confirm MPIN","confirm_mpin","password","Repeat MPIN",'inputmode="numeric" pattern="[0-9]{6}" maxlength="6"')}
        <button class="btn full" type="submit">Create account</button></form><p class="auth-links"><a href="/login">Already registered? Sign in</a></p>'''
    else:
        content = f'''<h1>{title}</h1><p class="muted">{subtitle}</p>{alert(message)}<form method="post" action="/recover">{token}{email}
        {input_field("Recovery ID","recovery_id",placeholder="8 digits",extra='inputmode="numeric" pattern="[0-9]{8}" maxlength="8"')}
        {input_field("Private recovery key","recovery_key","password","Saved recovery key",'maxlength="64" autocomplete="off"')}
        <label>Reset<select name="target" id="reset-target"><option value="password">Password</option><option value="mpin">MPIN</option></select></label>
        <label id="reset-label">New password<input name="new_credential" id="new-credential" type="password" minlength="10" maxlength="128" required></label>
        <label>Confirm new credential<input name="confirm" id="reset-confirm" type="password" minlength="10" maxlength="128" required></label>
        <button class="btn full">Reset access</button></form><p class="auth-links"><a href="/login">Back to sign in</a></p>'''
    return page(title, f'''<main class="auth-layout"><section class="auth-visual"><div class="brand"><span class="brand-icon">P</span> PocketLedger</div>
    <div class="hero"><div class="eyebrow">PERSONAL FINANCE</div><h2>Make every<br>rupee count.</h2><p>Track income, understand spending and stay within your own budget.</p>
    <div class="mock-card"><div class="mock-top"><span>Monthly overview</span><span class="dot"></span></div><div class="mock-balance">₹ 24,500<span>.00</span></div>
    <div class="mock-bars"><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div><small>Illustrative dashboard preview</small></div></div>
    <footer>Private by design · Local SQLite storage</footer></section><section class="auth-content"><div class="auth-card">{content}</div></section></main>''', "auth-page")


@app.middleware("http")
async def security(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/login")
@app.get("/register")
@app.get("/recover")
def auth_get(request: Request):
    session = get_session(request)
    mode = request.url.path[1:]
    if session and session["user_id"]:
        return redirect()
    if session:
        return auth_view(mode, session["csrf"], "Access updated. Sign in with your new credential." if request.query_params.get("reset") == "1" else "")
    token, csrf = issue_session()
    return attach(auth_view(mode, csrf), token)


async def form_session(request):
    session = get_session(request)
    form = await request.form(max_fields=30, max_files=0, max_part_size=65536)
    if not session or not hmac.compare_digest(session["csrf"], field(form, "csrf")):
        return None, form
    return session, form


@app.post("/register")
async def register(request: Request):
    session, form = await form_session(request)
    if not session:
        return Response("Invalid or expired form. Reload the page.", 403)
    if session["user_id"]:
        return redirect()
    name, email = field(form,"name").strip(), field(form,"email").strip().lower()
    pw, pin = field(form,"password"), field(form,"mpin")
    if limited(request,"register",email):
        message = "Too many attempts. Try again in 10 minutes."
    elif not 2 <= len(name) <= 60 or len(email)>254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        message = "Enter a valid name and email."
    elif not valid_password(pw) or pw != field(form,"confirm"):
        message = "Use matching passwords of 10–128 characters."
    elif not valid_mpin(pin) or pin != field(form,"confirm_mpin"):
        message = "Choose a matching six-digit MPIN; avoid simple common PINs."
    else:
        key = secrets.token_urlsafe(24)
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            while True:
                rid = f"{secrets.randbelow(100_000_000):08d}"
                if not con.execute("SELECT 1 FROM users WHERE recovery_id=?", (rid,)).fetchone():
                    break
            try:
                con.execute("INSERT INTO users(name,email,password,mpin,recovery_id,recovery_key) VALUES (?,?,?,?,?,?)",
                            (name,email,password_hash(pw),password_hash(pin),rid,sha(key)))
            except sqlite3.IntegrityError:
                return auth_view("register",session["csrf"],"Unable to register with this email. Try signing in.")
        return auth_view("register",session["csrf"],recovery=(rid,key))
    return auth_view("register",session["csrf"],message)


@app.post("/login")
async def login(request: Request):
    session, form = await form_session(request)
    if not session:
        return Response("Invalid or expired form. Reload the page.",403)
    if session["user_id"]:
        return redirect()
    email = field(form,"email").strip().lower()
    method, credential = field(form,"method"), field(form,"credential")
    if limited(request,"login",email):
        return auth_view("login",session["csrf"],"Too many attempts. Try again in 10 minutes.")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    valid = method in ("password","mpin") and (method!="mpin" or valid_mpin(credential))
    matched = verify(user[method] if user and method in ("password","mpin") else DUMMY,credential)
    if not user or not valid or not matched:
        return auth_view("login",session["csrf"],"Incorrect email or credential.")
    clear_attempts("login",email)
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token=?", (session["token"],))
    token, _ = issue_session(user["id"])
    return attach(redirect(),token)


@app.post("/recover")
async def recover(request: Request):
    session, form = await form_session(request)
    if not session:
        return Response("Invalid or expired form. Reload the page.",403)
    if session["user_id"]:
        return redirect()
    email, rid, key = field(form,"email").strip().lower(), field(form,"recovery_id"), field(form,"recovery_key")
    target, new = field(form,"target"), field(form,"new_credential")
    if limited(request,"recover",email):
        message = "Too many attempts. Try again in 10 minutes."
    elif target not in ("password","mpin") or new != field(form,"confirm") or not (valid_password(new) if target=="password" else valid_mpin(new)):
        message = "Choose a valid matching new password or MPIN."
    else:
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE email=? AND recovery_id=?", (email,rid)).fetchone()
            if user and len(key)<=64 and hmac.compare_digest(user["recovery_key"],sha(key)):
                con.execute(f"UPDATE users SET {target}=? WHERE id=?", (password_hash(new),user["id"]))
                con.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
                return redirect("/login?reset=1")
        message = "Invalid recovery details."
    return auth_view("recover",session["csrf"],message)


@app.post("/logout")
async def logout(request: Request):
    session,_ = await form_session(request)
    if not session:
        return Response("Invalid or expired form.",403)
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token=?", (session["token"],))
    response = redirect("/login")
    response.delete_cookie(COOKIE, path="/", httponly=True, secure=SECURE_COOKIE, samesite="strict")
    return response


def options(kind, selected):
    return "".join(f'<option data-kind="{k}" value="{esc(c)}" {"selected" if c==selected else ""}>{esc(c)}</option>'
                   for k,cats in CATEGORIES.items() for c in cats)


def month_link(month, msg=""):
    from urllib.parse import urlencode
    return redirect("/?" + urlencode({"month":month,"message":msg}))


def stat(label,value,sub,kind):
    return f'<article class="stat {kind}"><div class="stat-head">{label}<span class="stat-symbol">{ {"balance":"◎","income":"↗","expense":"↘","net":"≈"}[kind]}</span></div><strong>{money(value)}</strong><small>{sub}</small></article>'


@app.get("/")
def dashboard(request: Request):
    s = get_session(request)
    if not s or not s["user_id"]:
        return redirect("/login")
    uid = s["user_id"]
    q = request.query_params
    month = month_value(q.get("month"))
    kind_filter = q.get("kind","All")
    if kind_filter not in ("All","Income","Expense"):
        kind_filter = "All"
    search = q.get("q","")[:100].strip()
    with db() as con:
        rows = con.execute("SELECT * FROM transactions WHERE user_id=? AND substr(day,1,7)=? ORDER BY day DESC,id DESC",(uid,month)).fetchall()
        balance = con.execute("SELECT coalesce(sum(case kind when 'Income' then amount else -amount end),0) FROM transactions WHERE user_id=?",(uid,)).fetchone()[0]
        budget_row = con.execute("SELECT amount FROM budgets WHERE user_id=? AND month=?",(uid,month)).fetchone()
        edit_id = q.get("edit","")
        edit = con.execute("SELECT * FROM transactions WHERE id=? AND user_id=?",(edit_id,uid)).fetchone() if edit_id.isdigit() else None
        monthly = con.execute("""SELECT substr(day,1,7) m,
            sum(case when kind='Income' then amount else 0 end) income,
            sum(case when kind='Expense' then amount else 0 end) expense
            FROM transactions WHERE user_id=? AND day<=? GROUP BY m""",(uid,month+"-31")).fetchall()
    inc = sum(r["amount"] for r in rows if r["kind"]=="Income")
    exp = sum(r["amount"] for r in rows if r["kind"]=="Expense")
    budget = budget_row[0] if budget_row else 0
    pct = min(100, round(exp/budget*100)) if budget else 0
    cats = sorted(((c,sum(r["amount"] for r in rows if r["category"]==c and r["kind"]=="Expense")) for c in CATEGORIES["Expense"]),key=lambda x:-x[1])
    breakdown = "".join(f'<div class="category"><div><span>{esc(c)}</span><b>{money(v)}</b></div><div class="track"><i style="width:{round(v/exp*100)}%"></i></div></div>' for c,v in cats if v and exp) or '<div class="empty small">No expenses recorded this month.</div>'
    series = {r["m"]:(r["income"],r["expense"]) for r in monthly}
    y,m = (int(v) for v in month.split("-"))
    months = []
    for back in range(5,-1,-1):
        offset = y*12+m-1-back
        yy,mm = divmod(offset,12)
        if yy>=1:
            months.append(f"{yy:04d}-{mm+1:02d}")
    maximum = max([v for mo in months for v in series.get(mo,(0,0))]+[1])
    bars = "".join(f'<div class="bar-slot"><div class="bar-pair"><i class="income-bar" style="height:{round(series.get(mo,(0,0))[0]/maximum*100)}%" title="{esc(money(series.get(mo,(0,0))[0]))}"></i><i class="expense-bar" style="height:{round(series.get(mo,(0,0))[1]/maximum*100)}%" title="{esc(money(series.get(mo,(0,0))[1]))}"></i></div><small>{date.fromisoformat(mo+"-01").strftime("%b")}</small></div>' for mo in months)
    visible = [r for r in rows if (kind_filter=="All" or r["kind"]==kind_filter) and (not search or search.lower() in (r["note"]+" "+r["category"]).lower())]
    csrf = csrf_input(s["csrf"])
    table = "".join(f'''<tr><td><b>{esc(r["note"] or r["category"])}</b><small>{esc(r["day"])}</small></td><td>{esc(r["category"])}</td>
        <td><span class="pill {r["kind"].lower()}">{esc(r["kind"])}</span></td><td class="amount {r["kind"].lower()}">{'+' if r['kind']=='Income' else '−'}{money(r["amount"])}</td>
        <td><div class="actions"><a href="/?month={month}&edit={r["id"]}#entry">Edit</a><form method="post" action="/delete/{r["id"]}" data-confirm="Delete this transaction?">{csrf}<input type="hidden" name="month" value="{month}"><button class="text-button danger">Delete</button></form></div></td></tr>''' for r in visible)
    if not table:
        table = '<tr><td colspan="5"><div class="empty">No transactions to display. Add your first transaction.</div></td></tr>'
    default_kind = edit["kind"] if edit else "Expense"
    edit_fields = (f'<input type="hidden" name="id" value="{edit["id"]}">' if edit else "")
    edit_cat = edit["category"] if edit else "Food"
    entry_day = edit["day"] if edit else date.today().isoformat()
    entry_amount = f'{Decimal(edit["amount"])/100:.2f}' if edit else ""
    entry_note = esc(edit["note"]) if edit else ""
    selected = lambda k: "selected" if default_kind==k else ""
    budget_message = f"{money(max(0,budget-exp))} remaining" if budget and exp <= budget else (f"{money(exp-budget)} over budget" if budget else "Set a monthly spending limit to get started.")
    heading = date.fromisoformat(month+"-01").strftime("%B %Y")
    report = f'''<aside class="sidebar"><a href="/" class="brand"><span class="brand-icon">P</span> PocketLedger<span class="pro">PRO</span></a>
    <nav><a class="active" href="/#overview">◫ <span>Overview</span></a><a href="/#entry">＋ <span>Add transaction</span></a><a href="/#transactions">≡ <span>Transactions</span></a><a href="/#budget">◉ <span>Budget</span></a><a href="/export?month={month}">↓ <span>Export CSV</span></a></nav>
    <div class="sidebar-footer"><div class="avatar">{esc(s["name"][:1].upper())}</div><div><b>{esc(s["name"])}</b><small>Personal account</small></div><form method="post" action="/logout">{csrf}<button class="signout" title="Sign out">↪</button></form></div></aside>
    <main class="dashboard" id="overview"><header class="topbar"><div><div class="eyebrow">PERSONAL OVERVIEW</div><h1>Hi, {esc(s["name"].split()[0])}.</h1><p class="muted">Here's your financial activity for {heading}.</p></div>
    <form class="month-form" method="get"><label>View month<input type="month" value="{month}" name="month" required></label><button class="btn secondary">Apply</button></form></header>
    {alert(q.get("message","")[:130],False)}
    <section class="stats">{stat("Total balance",balance,"All recorded transactions","balance")}{stat("Income",inc,heading,"income")}{stat("Expenses",exp,heading,"expense")}{stat("Net change",inc-exp,"Income minus expenses","net")}</section>
    <div class="chart-grid"><section class="panel"><div class="panel-head"><div><h2>Cash flow</h2><p class="muted">Last six months</p></div><div class="legend"><span><i></i> Income</span><span><i></i> Expense</span></div></div><div class="chart" aria-label="Cash flow bar chart">{bars}</div></section>
    <section class="panel"><div class="panel-head"><div><h2>Spending breakdown</h2><p class="muted">By category · {heading}</p></div></div><div class="categories">{breakdown}</div></section></div>
    <div class="work-grid"><section class="panel" id="entry"><div class="panel-head"><div><h2>{"Edit transaction" if edit else "Add a transaction"}</h2><p class="muted">Record an income or expense.</p></div></div><form method="post" action="/save" class="entry-form">{csrf}{edit_fields}
    <div class="two"><label>Type<select name="kind" id="entry-kind"><option {selected("Expense")}>Expense</option><option {selected("Income")}>Income</option></select></label><label>Category<select name="category" id="entry-category">{options(default_kind,edit_cat)}</select></label></div>
    <div class="two"><label>Amount (₹)<input type="number" name="amount" min="0.01" max="100000000" step="0.01" placeholder="0.00" value="{entry_amount}" required></label><label>Date<input name="day" type="date" value="{entry_day}" required></label></div>
    <label>Note<input name="note" maxlength="120" placeholder="e.g. Groceries" value="{entry_note}"></label><button class="btn full">{"Save changes" if edit else "Add transaction"}</button>{'<a class="cancel" href="/?month='+month+'#entry">Cancel edit</a>' if edit else ''}</form></section>
    <section id="budget" class="panel budget"><div class="panel-head"><div><h2>Monthly budget</h2><p class="muted">{heading}</p></div></div><div class="budget-total"><strong>{money(exp)}</strong><span> / {money(budget) if budget else "Not set"}</span></div><div class="track budget-track"><i class="{"over" if budget and exp>budget else ""}" style="width:{pct}%"></i></div><p class="muted">{esc(budget_message)}</p>
    <form method="post" action="/budget">{csrf}<input type="hidden" name="month" value="{month}"><label>Budget limit (₹)<input name="amount" type="number" min="0" max="100000000" step="0.01" value="{Decimal(budget)/100:.2f}" required></label><button class="btn secondary full">Save budget</button></form></section></div>
    <section id="transactions" class="panel"><div class="panel-head"><div><h2>Transactions</h2><p class="muted">{len(visible)} matching records</p></div><a class="btn secondary" href="/export?month={month}">↓ Export CSV</a></div>
    <form class="filters" method="get"><input type="hidden" name="month" value="{month}"><input aria-label="Search transactions" name="q" placeholder="Search note or category" value="{esc(search)}"><select aria-label="Filter by type" name="kind">{"".join(f'<option {"selected" if kind_filter==k else ""}>{k}</option>' for k in ("All","Income","Expense"))}</select><button class="btn secondary">Filter</button></form>
    <div class="table-wrap"><table><thead><tr><th>Transaction</th><th>Category</th><th>Type</th><th>Amount</th><th>Actions</th></tr></thead><tbody>{table}</tbody></table></div></section><footer class="dashboard-footer">PocketLedger Pro · Personal finance tracker · Data stays in your local database</footer></main>'''
    return page("Dashboard",report,"app-page")


@app.post("/save")
async def save(request: Request):
    s,f = await form_session(request)
    if not s or not s["user_id"]:
        return Response("Unauthorized or invalid form.",403)
    try:
        day = date.fromisoformat(field(f,"day")).isoformat()
        kind,cat = field(f,"kind"),field(f,"category")
        if cat not in CATEGORIES.get(kind,()):
            raise ValueError("Choose the correct category.")
        value,note = amount(field(f,"amount")),field(f,"note").strip()[:120]
        ident = field(f,"id")
        with db() as con:
            if ident:
                row = con.execute("UPDATE transactions SET day=?,kind=?,category=?,amount=?,note=? WHERE id=? AND user_id=?",(day,kind,cat,value,note,int(ident),s["user_id"]))
                if not row.rowcount:
                    return Response("Transaction not found.",404)
            else:
                con.execute("INSERT INTO transactions(user_id,day,kind,category,amount,note) VALUES (?,?,?,?,?,?)",(s["user_id"],day,kind,cat,value,note))
        return month_link(day[:7],"Transaction saved.")
    except (ValueError,OverflowError):
        return month_link(month_value(field(f,"day")[:7]),"Invalid transaction. Check your entries.")


@app.post("/delete/{ident}")
async def delete(ident: int,request: Request):
    s,f = await form_session(request)
    if not s or not s["user_id"]:
        return Response("Unauthorized or invalid form.",403)
    with db() as con:
        row = con.execute("DELETE FROM transactions WHERE id=? AND user_id=?",(ident,s["user_id"]))
        if not row.rowcount:
            return Response("Transaction not found.",404)
    return month_link(month_value(field(f,"month")),"Transaction deleted.")


@app.post("/budget")
async def budget(request: Request):
    s,f = await form_session(request)
    if not s or not s["user_id"]:
        return Response("Unauthorized or invalid form.",403)
    month = month_value(field(f,"month"))
    try:
        value = amount(field(f,"amount"),True)
        with db() as con:
            if value:
                con.execute("INSERT INTO budgets VALUES (?,?,?) ON CONFLICT(user_id,month) DO UPDATE SET amount=excluded.amount",(s["user_id"],month,value))
            else:
                con.execute("DELETE FROM budgets WHERE user_id=? AND month=?",(s["user_id"],month))
        return month_link(month,"Budget updated.")
    except ValueError:
        return month_link(month,"Invalid budget amount.")


@app.get("/export")
def export(request: Request):
    s = get_session(request)
    if not s or not s["user_id"]:
        return redirect("/login")
    month = month_value(request.query_params.get("month"))
    with db() as con:
        rows = con.execute("SELECT * FROM transactions WHERE user_id=? AND substr(day,1,7)=? ORDER BY day",(s["user_id"],month)).fetchall()
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["Date","Type","Category","Amount INR","Note"])
    for r in rows:
        note = r["note"]
        if note.lstrip().startswith(("=","+","-","@","\t","\r")):
            note = "'" + note
        writer.writerow([r["day"],r["kind"],r["category"],f'{Decimal(r["amount"])/100:.2f}',note])
    return Response("\ufeff"+out.getvalue(),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="ledger-{month}.csv"'})


init_db()
if __name__ == "__main__":
    import uvicorn
    if os.getenv("LEDGER_OPEN_BROWSER") == "1":
        import threading, webbrowser, urllib.request
        def open_when_ready():
            for _ in range(30):
                try:
                    with urllib.request.urlopen("http://127.0.0.1:8085/login", timeout=1):
                        pass
                    webbrowser.open("http://127.0.0.1:8085")
                    return
                except OSError:
                    time.sleep(.3)
        threading.Thread(target=open_when_ready, daemon=True).start()
    uvicorn.run(app,host="127.0.0.1",port=8085)
