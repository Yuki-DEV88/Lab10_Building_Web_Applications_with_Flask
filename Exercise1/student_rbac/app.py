"""Role-Based Student Management System (Flask + Flask-Login + SQLAlchemy).

Roles:
    admin  - can view, add and delete student records
    viewer - can only view the list of students
"""
import os
import re
from functools import wraps
from urllib.parse import urljoin, urlparse

from flask import (Flask, abort, flash, redirect, render_template, request,
                   url_for)
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------------------------------------------------------
# App configuration
# ----------------------------------------------------------------------------
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///students.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
csrf = CSRFProtect(app)  # protects every POST form (add / delete / login / register)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

ROLE_ADMIN = "admin"
ROLE_VIEWER = "viewer"
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ----------------------------------------------------------------------------
# Models (the User model stores the role)
# ----------------------------------------------------------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default=ROLE_VIEWER)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def admin_required(view):
    """Use together with @login_required. Blocks non-admin users with a warning."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user.role != ROLE_ADMIN:
            flash("Permission denied: only admin users can add or delete "
                  "student records.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def is_safe_redirect(target):
    """Only allow redirects back to this same site (prevents open redirects)."""
    host = urlparse(request.host_url)
    dest = urlparse(urljoin(request.host_url, target))
    return dest.scheme in ("http", "https") and host.netloc == dest.netloc


# ----------------------------------------------------------------------------
# Authentication routes
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if not EMAIL_PATTERN.match(email):
            flash("Please enter a valid email address.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
        else:
            # Self-registration ALWAYS creates a viewer. Admins are created
            # through the database or the `flask create-user` command.
            user = User(email=email, role=ROLE_VIEWER)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        # The role is read from the database together with the user record
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user)
            flash(f"Login successful. Welcome, {user.email} (role: {user.role}).",
                  "success")
            next_page = request.args.get("next")
            if next_page and is_safe_redirect(next_page):
                return redirect(next_page)
            return redirect(url_for("dashboard"))

        flash("Login failed: invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ----------------------------------------------------------------------------
# Student routes
# ----------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    students = Student.query.order_by(Student.full_name).all()
    return render_template("dashboard.html", students=students)


@app.route("/students/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_student():
    if request.method == "GET":
        return redirect(url_for("dashboard"))

    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()

    if not full_name:
        flash("Full name is required.", "danger")
    elif not EMAIL_PATTERN.match(email):
        flash("Please enter a valid student email address.", "danger")
    elif Student.query.filter_by(email=email).first():
        flash("A student with that email already exists.", "danger")
    else:
        db.session.add(Student(full_name=full_name, email=email))
        db.session.commit()
        flash(f"Student '{full_name}' was added.", "success")

    return redirect(url_for("dashboard"))


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_student(student_id):
    student = db.session.get(Student, student_id)
    if student is None:
        abort(404)
    name = student.full_name
    db.session.delete(student)
    db.session.commit()
    flash(f"Student '{name}' was deleted.", "success")
    return redirect(url_for("dashboard"))


@app.errorhandler(404)
def not_found(_error):
    flash("The page or record you asked for was not found.", "warning")
    return redirect(url_for("dashboard" if current_user.is_authenticated else "login"))


# ----------------------------------------------------------------------------
# Database setup, demo data and CLI
# ----------------------------------------------------------------------------
def seed_demo_data():
    """Create demo accounts and students the first time the app runs."""
    if User.query.first() is not None:
        return

    admin = User(email="admin@example.com", role=ROLE_ADMIN)
    admin.set_password("Admin@12345")
    viewer = User(email="viewer@example.com", role=ROLE_VIEWER)
    viewer.set_password("Viewer@12345")
    db.session.add_all([admin, viewer])

    db.session.add_all([
        Student(full_name="Ana Reyes", email="ana.reyes@example.com"),
        Student(full_name="Ben Cruz", email="ben.cruz@example.com"),
        Student(full_name="Carla Lim", email="carla.lim@example.com"),
    ])
    db.session.commit()
    print("Demo accounts created:\n"
          "  admin  -> admin@example.com  / Admin@12345\n"
          "  viewer -> viewer@example.com / Viewer@12345\n"
          "Change or delete these before using the app for real.")


@app.cli.command("create-user")
def create_user():
    """Create a user with a chosen role:  flask create-user"""
    import getpass
    email = input("Email: ").strip().lower()
    role = input("Role (admin/viewer) [viewer]: ").strip().lower() or ROLE_VIEWER
    if role not in (ROLE_ADMIN, ROLE_VIEWER):
        print("Role must be 'admin' or 'viewer'.")
        return
    if not EMAIL_PATTERN.match(email) or User.query.filter_by(email=email).first():
        print("Invalid email, or that email already exists.")
        return
    password = getpass.getpass("Password (min 8 chars): ")
    if len(password) < 8:
        print("Password is too short.")
        return
    user = User(email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    print(f"Created {role} user {email}.")


with app.app_context():
    db.create_all()
    seed_demo_data()


if __name__ == "__main__":
    app.run(debug=True)
