import os, secrets, io
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import or_
import pandas as pd

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default="staff", nullable=False)

class Subscriber(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    name = db.Column(db.String(160), default="")
    phone = db.Column(db.String(60), default="")
    area = db.Column(db.String(120), default="")
    package = db.Column(db.String(120), default="")
    status = db.Column(db.String(40), default="فعال")
    expiry = db.Column(db.String(40), default="")
    balance = db.Column(db.Float, default=0)

class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    subscriber_id = db.Column(db.Integer, db.ForeignKey("subscriber.id"), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    note = db.Column(db.String(250), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    subscriber = db.relationship("Subscriber")

def create_app():
    app = Flask(__name__)
    is_render = os.environ.get("RENDER", "").lower() == "true"
    secret = os.environ.get("ALTAYI_SECRET")
    if is_render and not secret:
        raise RuntimeError("ALTAYI_SECRET must be set on Render")
    app.config["SECRET_KEY"] = secret or secrets.token_hex(32)
    db_url = os.environ.get("DATABASE_URL", "sqlite:///altayi.db")
    if db_url.startswith("postgres://"):
        db_url = db_url.replace("postgres://", "postgresql://", 1)
    if db_url.startswith("postgresql://"):
        db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
    if is_render and not db_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("DATABASE_URL must be a Render PostgreSQL URL")
    app.config.update(
        SQLALCHEMY_DATABASE_URI=db_url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True},
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=is_render,
    )
    db.init_app(app)

    @app.before_request
    def csrf_protect():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        if request.method == "POST":
            supplied = request.form.get("csrf_token", "")
            if not secrets.compare_digest(supplied, session["csrf_token"]):
                abort(400, "CSRF validation failed")

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": session.get("csrf_token", "")}

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
        if is_render:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    def login_required(fn):
        from functools import wraps
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("uid"):
                return redirect(url_for("login"))
            return fn(*args, **kwargs)
        return wrapper

    def admin_required(fn):
        from functools import wraps
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if session.get("role") != "admin":
                abort(403)
            return fn(*args, **kwargs)
        return wrapper

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = User.query.filter_by(username=request.form.get("username", "").strip()).first()
            if user and check_password_hash(user.password_hash, request.form.get("password", "")):
                session.clear()
                session["uid"] = user.id
                session["username"] = user.username
                session["role"] = user.role
                session["csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("dashboard"))
            flash("اسم المستخدم أو كلمة المرور غير صحيحة", "error")
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        return render_template("dashboard.html",
            subscriber_count=Subscriber.query.count(),
            active_count=Subscriber.query.filter_by(status="فعال").count(),
            total_balance=sum((x.balance or 0) for x in Subscriber.query.all()),
            payment_count=Payment.query.count())

    @app.route("/subscribers")
    @login_required
    def subscribers():
        q = request.args.get("q", "").strip()
        query = Subscriber.query
        if q:
            like = f"%{q}%"
            query = query.filter(or_(Subscriber.name.ilike(like), Subscriber.username.ilike(like), Subscriber.phone.ilike(like)))
        return render_template("subscribers.html", rows=query.order_by(Subscriber.id.desc()).all(), q=q)

    @app.route("/subscriber/new", methods=["GET", "POST"])
    @login_required
    def new_subscriber():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            if not username:
                flash("اسم المستخدم مطلوب", "error")
            elif Subscriber.query.filter_by(username=username).first():
                flash("اسم المستخدم موجود مسبقاً", "error")
            else:
                row = Subscriber(username=username, name=request.form.get("name","").strip(),
                    phone=request.form.get("phone","").strip(), area=request.form.get("area","").strip(),
                    package=request.form.get("package","").strip(), status=request.form.get("status","فعال"),
                    expiry=request.form.get("expiry","").strip(), balance=float(request.form.get("balance") or 0))
                db.session.add(row); db.session.commit()
                flash("تمت إضافة المشترك", "success")
                return redirect(url_for("subscribers"))
        return render_template("subscriber_form.html", row=None)

    @app.route("/subscriber/<int:id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_subscriber(id):
        row = Subscriber.query.get_or_404(id)
        if request.method == "POST":
            row.name=request.form.get("name","").strip()
            row.phone=request.form.get("phone","").strip()
            row.area=request.form.get("area","").strip()
            row.package=request.form.get("package","").strip()
            row.status=request.form.get("status","فعال")
            row.expiry=request.form.get("expiry","").strip()
            row.balance=float(request.form.get("balance") or 0)
            db.session.commit(); flash("تم تحديث بيانات المشترك", "success")
            return redirect(url_for("subscribers"))
        return render_template("subscriber_form.html", row=row)

    @app.post("/subscriber/<int:id>/delete")
    @login_required
    def delete_subscriber(id):
        row = Subscriber.query.get_or_404(id)
        Payment.query.filter_by(subscriber_id=id).delete()
        db.session.delete(row); db.session.commit()
        flash("تم حذف المشترك", "success")
        return redirect(url_for("subscribers"))

    @app.route("/payments", methods=["GET", "POST"])
    @login_required
    def payments():
        if request.method == "POST":
            username = request.form.get("username","").strip()
            try: amount = float(request.form.get("amount","0"))
            except ValueError: amount = 0
            row = Subscriber.query.filter_by(username=username).first()
            if not row or amount <= 0:
                flash("اختر مشتركاً وأدخل مبلغاً موجباً", "error")
            else:
                row.balance = (row.balance or 0) - amount
                db.session.add(Payment(subscriber_id=row.id, amount=amount, note=request.form.get("note","").strip()))
                db.session.commit(); flash("تم تسجيل التسديد", "success")
                return redirect(url_for("payments"))
        return render_template("payments.html", rows=Payment.query.order_by(Payment.created_at.desc()).limit(100).all(),
                               subscribers=Subscriber.query.order_by(Subscriber.username).all())

    @app.route("/import", methods=["GET", "POST"])
    @login_required
    def import_excel():
        if request.method == "POST":
            f = request.files.get("file")
            if not f or not f.filename.lower().endswith(".xlsx"):
                flash("ارفع ملف Excel بصيغة XLSX", "error")
            else:
                try:
                    frame = pd.read_excel(io.BytesIO(f.read()))
                    frame.columns = [str(c).strip().lower() for c in frame.columns]
                    if "username" not in frame.columns:
                        raise ValueError("يجب أن يحتوي Excel على عمود username")
                    added = 0
                    for _, item in frame.iterrows():
                        username = str(item.get("username","")).strip()
                        if not username or username == "nan": continue
                        row = Subscriber.query.filter_by(username=username).first()
                        if row is None:
                            row = Subscriber(username=username); db.session.add(row); added += 1
                        for col in ["name","phone","area","package","status","expiry","balance"]:
                            if col in frame.columns and pd.notna(item.get(col)):
                                setattr(row, col, float(item[col]) if col == "balance" else str(item[col]))
                    db.session.commit()
                    flash(f"تم استيراد البيانات. عدد المشتركين الجدد: {added}", "success")
                    return redirect(url_for("subscribers"))
                except Exception as exc:
                    db.session.rollback(); flash(f"تعذر قراءة الملف: {exc}", "error")
        return render_template("import.html")

    @app.route("/users", methods=["GET", "POST"])
    @login_required
    @admin_required
    def users():
        if request.method == "POST":
            username=request.form.get("username","").strip()
            password=request.form.get("password","")
            role=request.form.get("role","staff")
            if not username or len(password) < 12 or role not in ("admin","staff"):
                flash("تأكد من اسم المستخدم وكلمة مرور لا تقل عن 12 حرفاً", "error")
            elif User.query.filter_by(username=username).first():
                flash("اسم المستخدم موجود", "error")
            else:
                db.session.add(User(username=username,password_hash=generate_password_hash(password),role=role))
                db.session.commit(); flash("تم إنشاء المستخدم", "success")
                return redirect(url_for("users"))
        return render_template("users.html", rows=User.query.order_by(User.id).all())

    with app.app_context():
        db.create_all()
        if User.query.count() == 0:
            password = os.environ.get("ALTAYI_PASSWORD", "")
            if len(password) < 12:
                raise RuntimeError("Set ALTAYI_PASSWORD (at least 12 characters) before first startup")
            admin_name = os.environ.get("ALTAYI_ADMIN", "admin").strip()
            if not admin_name or len(admin_name) > 80:
                raise RuntimeError("ALTAYI_ADMIN must be 1-80 characters")
            db.session.add(User(username=admin_name, password_hash=generate_password_hash(password), role="admin"))
            db.session.commit()
    return app

app = create_app()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
