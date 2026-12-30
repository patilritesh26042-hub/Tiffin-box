import os, secrets, sqlite3
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 5
STATUSES = ["Pending", "Preparing", "Delivered", "Cancelled"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE CHECK(name<>''), description TEXT);
CREATE TABLE IF NOT EXISTS foods(id INTEGER PRIMARY KEY, name TEXT NOT NULL CHECK(name<>''),
  category_id INTEGER NOT NULL REFERENCES categories(id), price REAL CHECK(price>0), available TEXT);
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL CHECK(name<>''),
  phone TEXT NOT NULL CHECK(phone<>''), email TEXT, city TEXT);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
  food_id INTEGER NOT NULL REFERENCES foods(id), qty INTEGER CHECK(qty BETWEEN 1 AND 100),
  price REAL, status TEXT, created TEXT DEFAULT (date('now')));
"""

R = {
 "food": dict(table="foods", fields=["name", "category_id", "price", "available"],
   sql="SELECT f.*, c.name category FROM foods f JOIN categories c ON c.id=f.category_id",
   search=["name", "category"], filter="category"),
 "category": dict(table="categories", fields=["name", "description"],
   sql="SELECT * FROM categories", search=["name", "description"], filter=None),
 "customer": dict(table="customers", fields=["name", "phone", "email", "city"],
   sql="SELECT * FROM customers", search=["name", "phone", "email", "city"], filter="city"),
 "order": dict(table="orders", fields=["customer_id", "food_id", "qty", "status"],
   sql="""SELECT o.*, c.name customer, f.name food, o.qty*o.price total FROM orders o
          JOIN customers c ON c.id=o.customer_id JOIN foods f ON f.id=o.food_id""",
   search=["customer", "food", "status"], filter="status"),
}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def init_db():
    d = db()
    d.executescript(SCHEMA)
    if d.execute("SELECT 1 FROM users").fetchone():
        return
    for u, p, role in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
        d.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)", (u, generate_password_hash(p), role))
    d.executemany("INSERT INTO categories(name,description) VALUES(?,?)", [
        ("South Indian", "Dosas, idlis and more"), ("North Indian", "Curries and breads"),
        ("Fast Food", "Quick bites"), ("Beverages", "Hot and cold drinks"), ("Desserts", "Sweet dishes")])
    d.executemany("INSERT INTO foods(name,category_id,price,available) VALUES(?,?,?,'Yes')", [
        ("Masala Dosa", 1, 80), ("Idli Vada", 1, 60), ("Paneer Butter Masala", 2, 220),
        ("Butter Naan", 2, 45), ("Veg Burger", 3, 110), ("Margherita Pizza", 3, 240),
        ("Filter Coffee", 4, 30), ("Mango Lassi", 4, 70), ("Gulab Jamun", 5, 60)])
    d.executemany("INSERT INTO customers(name,phone,email,city) VALUES(?,?,?,?)", [
        ("Asha Patil", "9000000001", "asha@example.com", "Belagavi"),
        ("Rahul Kulkarni", "9000000002", "rahul@example.com", "Hubballi"),
        ("Sneha Desai", "9000000003", "sneha@example.com", "Belagavi"),
        ("Imran Shaikh", "9000000004", "imran@example.com", "Dharwad"),
        ("Priya Naik", "9000000005", "priya@example.com", "Hubballi"),
        ("Kiran Joshi", "9000000006", "kiran@example.com", "Dharwad")])
    for i in range(18):
        food = i * 4 % 9 + 1
        d.execute("""INSERT INTO orders(customer_id,food_id,qty,price,status,created)
          SELECT ?,id,?,price,?,date('now',?) FROM foods WHERE id=?""",
          (i % 6 + 1, i % 3 + 1, STATUSES[i % 4], f"-{i % 7} day", food))
    d.commit()

@app.before_request
def guard():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)
    if request.endpoint not in ("login", "static") and "role" not in session:
        return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(name=u["username"], role=u["role"])
            return redirect(url_for("home"))
        flash("Wrong username or password. Try again.", "danger")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/dashboard")
def dashboard():
    q = lambda s: db().execute(s).fetchall()
    stats = {n.title(): q(f"SELECT COUNT(*) FROM {n}")[0][0] for n in ("foods", "categories", "customers", "orders")}
    stats["Revenue (₹)"] = q("SELECT COALESCE(SUM(qty*price),0) FROM orders WHERE status<>'Cancelled'")[0][0]
    charts = [(title, kind, [r[0] for r in rows], [r[1] for r in rows]) for title, kind, rows in [
        ("Revenue by day", "line", q("SELECT created, SUM(qty*price) FROM orders WHERE status<>'Cancelled' GROUP BY created ORDER BY created")),
        ("Orders by status", "doughnut", q("SELECT status, COUNT(*) FROM orders GROUP BY status")),
        ("Top items by quantity", "bar", q("SELECT f.name, SUM(o.qty) n FROM orders o JOIN foods f ON f.id=o.food_id WHERE status<>'Cancelled' GROUP BY f.id ORDER BY n DESC LIMIT 5"))]]
    return render_template("dashboard.html", stats=stats, charts=charts)

RES = "<any(food,category,customer,order):res>"

def allow_write(res):
    if res in ("food", "category") and session["role"] != "admin":
        abort(403)

@app.route(f"/{RES}")
def view(res):
    c, q, f = R[res], request.args.get("q", "").strip(), request.args.get("f", "")
    where, args = [], []
    if q:
        where.append("(" + " OR ".join(f"{col} LIKE ?" for col in c["search"]) + ")")
        args += [f"%{q}%"] * len(c["search"])
    if f and c["filter"]:
        where.append(f"{c['filter']}=?")
        args.append(f)
    base = f"FROM ({c['sql']})" + (" WHERE " + " AND ".join(where) if where else "")
    total = db().execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(1, request.args.get("page", 1, type=int)), pages)
    rows = db().execute(f"SELECT * {base} ORDER BY id DESC LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    filters = [r[0] for r in db().execute(f"SELECT DISTINCT {c['filter']} FROM ({c['sql']}) ORDER BY 1")] if c["filter"] else []
    return render_template(f"{res}_view.html", mode="list", res=res, rows=rows, q=q, f=f,
        filters=filters, page=page, pages=pages, total=total,
        can_edit=res in ("customer", "order") or session["role"] == "admin")

@app.route(f"/{RES}/add", methods=["GET", "POST"])
@app.route(f"/{RES}/edit/<int:id>", methods=["GET", "POST"])
def form(res, id=None):
    allow_write(res)
    c, d = R[res], db()
    old = d.execute(f"SELECT * FROM {c['table']} WHERE id=?", (id,)).fetchone() if id else {}
    if old is None:
        abort(404)
    if request.method == "POST":
        try:
            data = {k: request.form[k].strip() for k in c["fields"]}
            if res == "food":
                data["price"] = float(data["price"])
            if res == "order":
                data["qty"] = int(data["qty"])
                if data["status"] not in STATUSES:
                    raise ValueError
                food = d.execute("SELECT * FROM foods WHERE id=?", (data["food_id"],)).fetchone()
                same = id and str(old["food_id"]) == data["food_id"]
                if not food or (food["available"] != "Yes" and not same):
                    raise ValueError
                data["price"] = old["price"] if same else food["price"]
            cols, vals = list(data), list(data.values())
            if id:
                d.execute(f"UPDATE {c['table']} SET {','.join(k + '=?' for k in cols)} WHERE id=?", vals + [id])
            else:
                d.execute(f"INSERT INTO {c['table']}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)
            d.commit()
            flash(f"{res.title()} saved.", "success")
            return redirect(url_for("view", res=res))
        except (ValueError, sqlite3.IntegrityError):
            flash("Not saved. Check for empty, duplicate or out-of-range values.", "danger")
    opts = {t: d.execute(f"SELECT * FROM {t} ORDER BY name").fetchall() for t in ("categories", "customers", "foods")}
    return render_template(f"{res}_add.html", mode="form", res=res, id=id, opts=opts,
        statuses=STATUSES, item=request.form if request.method == "POST" else old)

@app.post(f"/{RES}/delete/<int:id>")
def delete(res, id):
    allow_write(res)
    try:
        db().execute(f"DELETE FROM {R[res]['table']} WHERE id=?", (id,))
        db().commit()
        flash(f"{res.title()} deleted.", "success")
    except sqlite3.IntegrityError:
        flash("This record is used elsewhere. Delete the linked records first.", "danger")
    return redirect(url_for("view", res=res))

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run()