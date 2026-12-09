import hmac
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config

app = Flask(__name__)
app.config.from_object(Config)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_REGEX = re.compile(r"^[0-9+\-\s()]{7,20}$")
PUBLIC_ROLES = {"Donor", "Requester", "NGO"}
ALL_ROLES = {"Donor", "Requester", "NGO", "Admin"}

ROLE_DASHBOARD_MAP = {
    "Donor": "donor_dashboard",
    "NGO": "ngo_dashboard",
    "Requester": "requester_dashboard",
    "Admin": "admin_dashboard",
}


def utc_now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db():
    conn = sqlite3.connect(app.config["DATABASE_PATH"])
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_column(cur, table, column, definition):
    existing = {row["name"] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    """Initialize SQLite schema from database.sql and seed the default Admin account."""
    conn = get_db()
    with open(app.config["SCHEMA_PATH"], "r", encoding="utf-8") as schema_file:
        conn.executescript(schema_file.read())

    cur = conn.cursor()
    # Safe column upgrades if an older foodshare.db already existed
    _ensure_column(cur, "users", "organization", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(cur, "users", "address", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(cur, "users", "is_active", "INTEGER NOT NULL DEFAULT 1")
    _ensure_column(cur, "donations", "admin_remarks", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(cur, "donations", "updated_at", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(cur, "donation_requests", "updated_at", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(cur, "feedback", "role", "TEXT NOT NULL DEFAULT 'Community'")
    _ensure_column(cur, "feedback", "is_featured", "INTEGER NOT NULL DEFAULT 1")

    admin_email = app.config["DEFAULT_ADMIN_EMAIL"].strip().lower()
    admin_row = cur.execute(
        "SELECT id FROM users WHERE LOWER(TRIM(email)) = ?",
        (admin_email,),
    ).fetchone()
    if not admin_row:
        cur.execute(
            """
            INSERT INTO users (name, email, password_hash, role, phone, organization, address, is_active, created_at)
            VALUES (?, ?, ?, 'Admin', '', 'FoodShare HQ', '', 1, ?)
            """,
            (
                app.config["DEFAULT_ADMIN_NAME"],
                admin_email,
                generate_password_hash(app.config["DEFAULT_ADMIN_PASS"]),
                utc_now_iso(),
            ),
        )

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Security: CSRF, Session Hydration, and Headers
# ---------------------------------------------------------------------------

def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def _is_api_request():
    return request.path.startswith("/api/")


@app.context_processor
def inject_template_globals():
    current_user = None
    unread_count = 0
    if "user_id" in session:
        current_user = {
            "id": session["user_id"],
            "name": session.get("user_name", ""),
            "email": session.get("user_email", ""),
            "role": session.get("user_role", "Donor"),
            "phone": session.get("user_phone", ""),
        }
        try:
            conn = get_db()
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM notifications WHERE user_id = ? AND is_read = 0",
                (session["user_id"],),
            ).fetchone()
            unread_count = row["cnt"] if row else 0
            conn.close()
        except sqlite3.Error:
            unread_count = 0

    return {
        "csrf_token": get_csrf_token,
        "current_user": current_user,
        "unread_notifications_count": unread_count,
        "food_categories": app.config["FOOD_CATEGORIES"],
        "freshness_levels": app.config["FRESHNESS_LEVELS"],
        "dashboard_endpoint": ROLE_DASHBOARD_MAP.get(
            current_user["role"], "index"
        )
        if current_user
        else "index",
    }


@app.before_request
def security_before_request():
    # Ensure active account check for logged-in sessions
    if "user_id" in session:
        conn = get_db()
        user = conn.execute(
            "SELECT id, name, email, role, phone, is_active FROM users WHERE id = ?",
            (session["user_id"],),
        ).fetchone()
        conn.close()
        if not user or user["is_active"] != 1:
            session.clear()
            if _is_api_request():
                return jsonify({"error": "Your account session is invalid or deactivated."}), 401
            flash("Your session has ended or your account was deactivated.", "warning")
            return redirect(url_for("login_page"))
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        session["user_role"] = user["role"]
        session["user_phone"] = user["phone"]

    # Enforce CSRF on all state-changing requests
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        session_token = session.get("_csrf_token")
        provided_token = (
            request.headers.get("X-CSRFToken")
            or request.form.get("csrf_token")
            or ""
        )
        if (
            not session_token
            or not provided_token
            or not hmac.compare_digest(str(session_token), str(provided_token))
        ):
            if _is_api_request():
                return jsonify({"error": "Invalid or missing CSRF token. Please refresh the page."}), 400
            flash("Security check failed (invalid CSRF token). Please try again.", "danger")
            return redirect(request.referrer or url_for("index")), 400


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


# ---------------------------------------------------------------------------
# Auth & RBAC Decorators
# ---------------------------------------------------------------------------

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            if _is_api_request():
                return jsonify({"error": "Authentication required."}), 401
            flash("Please log in to continue.", "info")
            return redirect(url_for("login_page", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                if _is_api_request():
                    return jsonify({"error": "Authentication required."}), 401
                flash("Please log in to continue.", "info")
                return redirect(url_for("login_page", next=request.path))
            if session.get("user_role") not in roles:
                if _is_api_request():
                    return jsonify({"error": "You do not have permission to perform this action."}), 403
                return render_template(
                    "error.html",
                    code=403,
                    title="Access Denied",
                    message="You do not have permission to access this page.",
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def admin_required(fn):
    return role_required("Admin")(fn)


# ---------------------------------------------------------------------------
# Validation, Formatting, Upload & Notification Helpers
# ---------------------------------------------------------------------------

def format_datetime_display(raw_value):
    if not raw_value:
        return ""
    try:
        cleaned = raw_value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if len(raw_value) <= 10:
            return dt.strftime("%b %d, %Y")
        return dt.strftime("%b %d, %Y %I:%M %p")
    except ValueError:
        return raw_value


def parse_expiry_dt(raw_expiry):
    if not raw_expiry:
        return None
    try:
        if len(raw_expiry) == 10:
            dt = datetime.strptime(raw_expiry, "%Y-%m-%d")
            return dt.replace(hour=23, minute=59, second=59)
        return datetime.fromisoformat(raw_expiry.replace("Z", ""))
    except ValueError:
        return None


def is_donation_expired(raw_expiry):
    dt = parse_expiry_dt(raw_expiry)
    if not dt:
        return False
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt < datetime.now()


def validate_donation_dates(packed_date, expiry_date):
    exp_dt = parse_expiry_dt(expiry_date)
    if not exp_dt:
        return False, "Please provide a valid expiry date and time."
    if exp_dt.tzinfo is not None:
        exp_dt = exp_dt.astimezone(timezone.utc).replace(tzinfo=None)
    if exp_dt < datetime.now():
        return False, "Expiry date/time cannot be in the past."

    if packed_date:
        try:
            packed_dt = datetime.strptime(packed_date, "%Y-%m-%d")
        except ValueError:
            return False, "Packed date must be a valid date (YYYY-MM-DD)."
        if packed_dt.date() > exp_dt.date():
            return False, "Packed date cannot be after the expiry date."
    return True, ""


def _allowed_extension(filename):
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in app.config["ALLOWED_EXTENSIONS"]


def _valid_image_magic_bytes(file_storage):
    pos = file_storage.stream.tell()
    header = file_storage.stream.read(16)
    file_storage.stream.seek(pos)
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if header.startswith(b"\xff\xd8\xff"):
        return True
    if header.startswith((b"GIF87a", b"GIF89a")):
        return True
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return True
    return False


def save_uploaded_image(file_storage):
    if not file_storage or not file_storage.filename:
        return None, None
    filename = secure_filename(file_storage.filename)
    if not filename or not _allowed_extension(filename):
        return None, "Invalid image format. Allowed formats: PNG, JPG, JPEG, WEBP, GIF."
    if not _valid_image_magic_bytes(file_storage):
        return None, "Uploaded file content is not a valid image."
    unique_name = f"{uuid.uuid4().hex[:12]}_{filename}"
    dest_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_name)
    file_storage.save(dest_path)
    return f"/static/uploads/{unique_name}", None


def delete_local_upload(img_url):
    if img_url and img_url.startswith("/static/uploads/"):
        filename = os.path.basename(img_url)
        full_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        if os.path.isfile(full_path):
            try:
                os.remove(full_path)
            except OSError:
                pass


def create_notification(conn, user_id, title, message, link=""):
    conn.execute(
        """
        INSERT INTO notifications (user_id, title, message, link, is_read, created_at)
        VALUES (?, ?, ?, ?, 0, ?)
        """,
        (user_id, title, message, link, utc_now_iso()),
    )


def notify_admins(conn, title, message, link=""):
    admins = conn.execute(
        "SELECT id FROM users WHERE role = 'Admin' AND is_active = 1"
    ).fetchall()
    for adm in admins:
        create_notification(conn, adm["id"], title, message, link)


def serialize_donation(row, conn, current_user_id, current_user_role):
    item = dict(row)
    item["expiry_formatted"] = format_datetime_display(item.get("expiry_date", ""))
    item["packed_formatted"] = format_datetime_display(item.get("packed_date", ""))
    item["created_formatted"] = format_datetime_display(item.get("created_at", ""))
    item["is_expired"] = is_donation_expired(item.get("expiry_date", ""))

    req_rows = conn.execute(
        """
        SELECT dr.id, dr.donation_id, dr.requester_id, dr.pickup_note, dr.status, dr.created_at,
               u.name AS requester_name, u.role AS requester_role, u.organization AS requester_org,
               u.phone AS requester_phone, u.email AS requester_email
        FROM donation_requests dr
        JOIN users u ON u.id = dr.requester_id
        WHERE dr.donation_id = ?
        ORDER BY dr.id ASC
        """,
        (item["id"],),
    ).fetchall()

    requests_list = [dict(r) for r in req_rows]
    my_request = next(
        (r for r in requests_list if r["requester_id"] == current_user_id),
        None,
    )

    is_assigned_to_me = item.get("requested_by") == current_user_id
    is_donor_owner = item.get("donor_id") == current_user_id
    can_view_contact = (
        current_user_role == "Admin"
        or is_donor_owner
        or is_assigned_to_me
        or item.get("status") == "Approved"
        or (my_request is not None and my_request["status"] == "Approved")
    )

    if not can_view_contact:
        item["contact"] = ""

    # Expose full request list to Admin; expose safe summary to Donor; never expose other requesters' PII
    if current_user_role == "Admin":
        for req in requests_list:
            req["created_formatted"] = format_datetime_display(req["created_at"])
        item["requests"] = requests_list
    elif is_donor_owner:
        item["requests"] = [
            {
                "id": r["id"],
                "requester_name": r["requester_name"],
                "requester_role": r["requester_role"],
                "requester_org": r["requester_org"],
                "pickup_note": r["pickup_note"],
                "status": r["status"],
                "created_formatted": format_datetime_display(r["created_at"]),
            }
            for r in requests_list
        ]
    else:
        item["requests"] = []

    item["request_count"] = len(requests_list)
    item["pending_request_count"] = sum(1 for r in requests_list if r["status"] == "Pending")
    item["my_request_status"] = my_request["status"] if my_request else None
    item["my_request_id"] = my_request["id"] if my_request else None
    item["is_assigned_to_me"] = is_assigned_to_me
    item["is_donor_owner"] = is_donor_owner
    return item


def _user_can_view_donation(item, user_id, user_role):
    if user_role == "Admin":
        return True
    if item["donor_id"] == user_id:
        return True
    if item["status"] == "Approved":
        return True
    if item.get("requested_by") == user_id:
        return True
    if item.get("my_request_status") is not None:
        return True
    return False


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(413)
def handle_file_too_large(_err):
    if _is_api_request():
        return jsonify({"error": "File is too large. Maximum allowed image size is 5 MB."}), 413
    flash("Uploaded file is too large. Maximum allowed size is 5 MB.", "danger")
    return redirect(request.referrer or url_for("index")), 413


@app.errorhandler(404)
def handle_not_found(_err):
    if _is_api_request():
        return jsonify({"error": "Resource not found."}), 404
    return render_template(
        "error.html",
        code=404,
        title="Page Not Found",
        message="The page or donation you are looking for could not be found.",
    ), 404


# ---------------------------------------------------------------------------
# Public & Auth HTML Pages
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    conn = get_db()
    stats = {
        "total_donations": conn.execute("SELECT COUNT(*) FROM donations").fetchone()[0],
        "approved_or_shared": conn.execute(
            "SELECT COUNT(*) FROM donations WHERE status IN ('Approved', 'Requested', 'Collected')"
        ).fetchone()[0],
        "total_ngos": conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'NGO' AND is_active = 1"
        ).fetchone()[0],
        "total_donors": conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'Donor' AND is_active = 1"
        ).fetchone()[0],
    }
    featured_donations = conn.execute(
        """
        SELECT d.id, d.food_name, d.category, d.quantity, d.freshness, d.location, d.expiry_date, d.img_url,
               u.name AS donor_name
        FROM donations d
        JOIN users u ON u.id = d.donor_id
        WHERE d.status = 'Approved'
        ORDER BY d.id DESC
        LIMIT 3
        """
    ).fetchall()
    featured_feedback = conn.execute(
        """
        SELECT name, role, rating, message, created_at
        FROM feedback
        WHERE is_featured = 1
        ORDER BY id DESC
        LIMIT 3
        """
    ).fetchall()
    conn.close()

    previews = []
    for row in featured_donations:
        d = dict(row)
        d["expiry_formatted"] = format_datetime_display(d["expiry_date"])
        previews.append(d)

    return render_template(
        "index.html",
        stats=stats,
        featured_donations=previews,
        featured_feedback=[dict(f) for f in featured_feedback],
    )


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if "user_id" in session:
        return redirect(url_for(ROLE_DASHBOARD_MAP.get(session.get("user_role"), "index")))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        next_url = request.form.get("next") or ""

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("login.html", email=email), 400

        conn = get_db()
        user = conn.execute(
            "SELECT id, name, email, password_hash, role, phone, is_active FROM users WHERE LOWER(TRIM(email)) = ?",
            (email,),
        ).fetchone()
        conn.close()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "danger")
            return render_template("login.html", email=email), 401

        if user["is_active"] != 1:
            flash("Your account has been deactivated. Please contact an administrator.", "danger")
            return render_template("login.html", email=email), 403

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        session["user_role"] = user["role"]
        session["user_phone"] = user["phone"]
        get_csrf_token()

        flash(f"Welcome back, {user['name']}!", "success")
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return redirect(url_for(ROLE_DASHBOARD_MAP.get(user["role"], "index")))

    return render_template("login.html", email="")


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if "user_id" in session:
        return redirect(url_for(ROLE_DASHBOARD_MAP.get(session.get("user_role"), "index")))

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        phone = (request.form.get("phone") or "").strip()
        organization = (request.form.get("organization") or "").strip()
        address = (request.form.get("address") or "").strip()
        role = (request.form.get("role") or "Donor").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        form_data = {
            "name": name,
            "email": email,
            "phone": phone,
            "organization": organization,
            "address": address,
            "role": role,
        }

        if role not in PUBLIC_ROLES:
            flash("Invalid role selected. Public registration supports Donor, Requester, or NGO only.", "danger")
            return render_template("register.html", form=form_data), 403
        if len(name) < 2:
            flash("Full name must be at least 2 characters.", "danger")
            return render_template("register.html", form=form_data), 400
        if not EMAIL_REGEX.match(email):
            flash("Please provide a valid email address.", "danger")
            return render_template("register.html", form=form_data), 400
        if phone and not PHONE_REGEX.match(phone):
            flash("Please provide a valid phone number (7–20 digits/symbols).", "danger")
            return render_template("register.html", form=form_data), 400
        if len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
            return render_template("register.html", form=form_data), 400
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html", form=form_data), 400

        conn = get_db()
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(TRIM(email)) = ?",
            (email,),
        ).fetchone()
        if existing:
            conn.close()
            flash("An account with this email already exists.", "danger")
            return render_template("register.html", form=form_data), 409

        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (name, email, password_hash, role, phone, organization, address, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                name,
                email,
                generate_password_hash(password),
                role,
                phone,
                organization,
                address,
                utc_now_iso(),
            ),
        )
        user_id = cur.lastrowid
        create_notification(
            conn,
            user_id,
            "Welcome to FoodShare!",
            f"Your {role} account is ready. Explore your dashboard to get started.",
            url_for(ROLE_DASHBOARD_MAP.get(role, "index")),
        )
        conn.commit()
        conn.close()

        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        session["user_name"] = name
        session["user_email"] = email
        session["user_role"] = role
        session["user_phone"] = phone
        get_csrf_token()

        flash(f"Welcome to FoodShare, {name}! Your {role} account has been created.", "success")
        return redirect(url_for(ROLE_DASHBOARD_MAP.get(role, "index")))

    selected_role = request.args.get("role", "Donor")
    if selected_role not in PUBLIC_ROLES:
        selected_role = "Donor"
    return render_template("register.html", form={"role": selected_role})


@app.route("/logout", methods=["POST"])
def logout_page():
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Role Dashboards & Pages
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard_redirect():
    endpoint = ROLE_DASHBOARD_MAP.get(session.get("user_role"), "index")
    return redirect(url_for(endpoint))


@app.route("/donor/dashboard")
@role_required("Donor")
def donor_dashboard():
    return render_template("donor_dashboard.html")


@app.route("/ngo/dashboard")
@role_required("NGO")
def ngo_dashboard():
    return render_template("ngo_dashboard.html")


@app.route("/requester/dashboard")
@role_required("Requester")
def requester_dashboard():
    return render_template("requester_dashboard.html")


@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    return render_template("admin_dashboard.html")


@app.route("/donations/<int:donation_id>")
@login_required
def donation_details_page(donation_id):
    conn = get_db()
    row = conn.execute(
        """
        SELECT d.*,
               donor.name AS donor_name,
               donor.organization AS donor_org,
               req_user.name AS requester_name,
               req_user.role AS requester_role,
               req_user.organization AS requester_org
        FROM donations d
        JOIN users donor ON donor.id = d.donor_id
        LEFT JOIN users req_user ON req_user.id = d.requested_by
        WHERE d.id = ?
        """,
        (donation_id,),
    ).fetchone()

    if not row:
        conn.close()
        return render_template(
            "error.html",
            code=404,
            title="Donation Not Found",
            message="This food donation does not exist or has been removed.",
        ), 404

    item = serialize_donation(row, conn, session["user_id"], session["user_role"])
    conn.close()

    if not _user_can_view_donation(item, session["user_id"], session["user_role"]):
        return render_template(
            "error.html",
            code=403,
            title="Access Restricted",
            message="This donation is not publicly available for your account.",
        ), 403

    return render_template("donation_details.html", donation=item)


@app.route("/feedback")
def feedback_page():
    return render_template("feedback.html")


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    conn = get_db()
    user_id = session["user_id"]

    if request.method == "POST":
        action = request.form.get("action", "update_profile")

        if action == "update_profile":
            name = (request.form.get("name") or "").strip()
            phone = (request.form.get("phone") or "").strip()
            organization = (request.form.get("organization") or "").strip()
            address = (request.form.get("address") or "").strip()

            if len(name) < 2:
                conn.close()
                flash("Name must be at least 2 characters.", "danger")
                return redirect(url_for("profile_page"))
            if phone and not PHONE_REGEX.match(phone):
                conn.close()
                flash("Please enter a valid phone number.", "danger")
                return redirect(url_for("profile_page"))

            conn.execute(
                """
                UPDATE users
                SET name = ?, phone = ?, organization = ?, address = ?
                WHERE id = ?
                """,
                (name, phone, organization, address, user_id),
            )
            conn.commit()
            session["user_name"] = name
            session["user_phone"] = phone
            flash("Profile details updated successfully.", "success")

        elif action == "change_password":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if not row or not check_password_hash(row["password_hash"], current_pw):
                conn.close()
                flash("Current password is incorrect.", "danger")
                return redirect(url_for("profile_page"))
            if len(new_pw) < 6:
                conn.close()
                flash("New password must be at least 6 characters.", "danger")
                return redirect(url_for("profile_page"))
            if new_pw != confirm_pw:
                conn.close()
                flash("New passwords do not match.", "danger")
                return redirect(url_for("profile_page"))

            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_pw), user_id),
            )
            conn.commit()
            flash("Password changed successfully.", "success")

    user = conn.execute(
        """
        SELECT id, name, email, role, phone, organization, address, is_active, created_at
        FROM users WHERE id = ?
        """,
        (user_id,),
    ).fetchone()

    role = user["role"]
    summary = {}
    if role == "Donor":
        summary["donations_submitted"] = conn.execute(
            "SELECT COUNT(*) FROM donations WHERE donor_id = ?", (user_id,)
        ).fetchone()[0]
        summary["donations_assigned"] = conn.execute(
            "SELECT COUNT(*) FROM donations WHERE donor_id = ? AND status IN ('Requested', 'Collected')",
            (user_id,),
        ).fetchone()[0]
    elif role in {"NGO", "Requester"}:
        summary["requests_sent"] = conn.execute(
            "SELECT COUNT(*) FROM donation_requests WHERE requester_id = ?", (user_id,)
        ).fetchone()[0]
        summary["requests_approved"] = conn.execute(
            "SELECT COUNT(*) FROM donation_requests WHERE requester_id = ? AND status = 'Approved'",
            (user_id,),
        ).fetchone()[0]
    else:
        summary["total_users"] = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        summary["total_donations"] = conn.execute("SELECT COUNT(*) FROM donations").fetchone()[0]

    summary["feedback_count"] = conn.execute(
        "SELECT COUNT(*) FROM feedback WHERE user_id = ?", (user_id,)
    ).fetchone()[0]
    conn.close()

    user_dict = dict(user)
    user_dict["created_formatted"] = format_datetime_display(user_dict["created_at"])
    return render_template("profile.html", user=user_dict, summary=summary)


# ---------------------------------------------------------------------------
# REST API: Authentication & Profile
# ---------------------------------------------------------------------------

@app.route("/api/csrf-token")
def api_csrf_token():
    return jsonify({"csrf_token": get_csrf_token()})


@app.route("/api/me")
def api_me():
    if "user_id" not in session:
        return jsonify({"authenticated": False})
    return jsonify(
        {
            "authenticated": True,
            "user": {
                "id": session["user_id"],
                "name": session.get("user_name"),
                "email": session.get("user_email"),
                "role": session.get("user_role"),
                "phone": session.get("user_phone", ""),
            },
        }
    )


@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    phone = (data.get("phone") or "").strip()
    organization = (data.get("organization") or "").strip()
    address = (data.get("address") or "").strip()
    role = (data.get("role") or "Donor").strip()

    # Never allow public registration of Admin accounts
    if role == "Admin":
        return jsonify({"error": "Admin accounts cannot be created via public registration."}), 403
    if role not in PUBLIC_ROLES:
        return jsonify({"error": "Role must be Donor, Requester, or NGO."}), 400
    if len(name) < 2:
        return jsonify({"error": "Name must be at least 2 characters."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please provide a valid email address."}), 400
    if phone and not PHONE_REGEX.match(phone):
        return jsonify({"error": "Please provide a valid phone number."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    conn = get_db()
    existing = conn.execute(
        "SELECT id FROM users WHERE LOWER(TRIM(email)) = ?",
        (email,),
    ).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "An account with this email already exists."}), 409

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO users (name, email, password_hash, role, phone, organization, address, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            name,
            email,
            generate_password_hash(password),
            role,
            phone,
            organization,
            address,
            utc_now_iso(),
        ),
    )
    user_id = cur.lastrowid
    conn.commit()
    conn.close()

    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["user_name"] = name
    session["user_email"] = email
    session["user_role"] = role
    session["user_phone"] = phone
    csrf = get_csrf_token()

    return jsonify(
        {
            "message": f"Welcome to FoodShare, {name}!",
            "csrf_token": csrf,
            "redirect": url_for(ROLE_DASHBOARD_MAP.get(role, "index")),
            "user": {
                "id": user_id,
                "name": name,
                "email": email,
                "role": role,
                "phone": phone,
            },
        }
    ), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    conn = get_db()
    user = conn.execute(
        "SELECT id, name, email, password_hash, role, phone, is_active FROM users WHERE LOWER(TRIM(email)) = ?",
        (email,),
    ).fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401
    if user["is_active"] != 1:
        return jsonify({"error": "Account is deactivated. Please contact Admin."}), 403

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["user_name"] = user["name"]
    session["user_email"] = user["email"]
    session["user_role"] = user["role"]
    session["user_phone"] = user["phone"]
    csrf = get_csrf_token()

    return jsonify(
        {
            "message": f"Welcome back, {user['name']}!",
            "csrf_token": csrf,
            "redirect": url_for(ROLE_DASHBOARD_MAP.get(user["role"], "index")),
            "user": {
                "id": user["id"],
                "name": user["name"],
                "email": user["email"],
                "role": user["role"],
                "phone": user["phone"],
            },
        }
    )


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"message": "Logged out successfully."})


# ---------------------------------------------------------------------------
# REST API: Donations & Pickup Requests
# ---------------------------------------------------------------------------

@app.route("/api/donations", methods=["GET", "POST"])
@login_required
def api_donations():
    conn = get_db()
    user_id = session["user_id"]
    user_role = session["user_role"]

    if request.method == "GET":
        q = (request.args.get("q") or "").strip().lower()
        category = (request.args.get("category") or "").strip()
        location = (request.args.get("location") or "").strip().lower()
        status_filter = (request.args.get("status") or "").strip()
        mine_only = request.args.get("mine") == "1"

        sql = """
            SELECT d.*,
                   donor.name AS donor_name,
                   donor.organization AS donor_org,
                   req_user.name AS requester_name,
                   req_user.role AS requester_role,
                   req_user.organization AS requester_org
            FROM donations d
            JOIN users donor ON donor.id = d.donor_id
            LEFT JOIN users req_user ON req_user.id = d.requested_by
            WHERE 1=1
        """
        params = []

        # Strict role-based visibility
        if user_role == "Admin":
            pass
        elif user_role == "Donor":
            sql += " AND d.donor_id = ?"
            params.append(user_id)
        else:
            # NGO & Requester: only approved donations or donations they requested/were assigned
            sql += """
                AND (
                    d.status = 'Approved'
                    OR d.requested_by = ?
                    OR EXISTS (
                        SELECT 1 FROM donation_requests dr
                        WHERE dr.donation_id = d.id AND dr.requester_id = ?
                    )
                )
            """
            params.extend([user_id, user_id])

        if mine_only and user_role == "Donor":
            sql += " AND d.donor_id = ?"
            params.append(user_id)

        if q:
            sql += " AND (LOWER(d.food_name) LIKE ? OR LOWER(d.notes) LIKE ? OR LOWER(donor.name) LIKE ?)"
            like_q = f"%{q}%"
            params.extend([like_q, like_q, like_q])
        if category and category != "All":
            sql += " AND d.category = ?"
            params.append(category)
        if location:
            sql += " AND LOWER(d.location) LIKE ?"
            params.append(f"%{location}%")
        if status_filter and status_filter != "All":
            sql += " AND d.status = ?"
            params.append(status_filter)

        sql += " ORDER BY d.id DESC"
        rows = conn.execute(sql, params).fetchall()
        result = [serialize_donation(r, conn, user_id, user_role) for r in rows]
        conn.close()
        return jsonify(result)

    # POST: Only Donor role can create food donations
    if user_role != "Donor":
        conn.close()
        return jsonify({"error": "Only Donor accounts can submit food donations."}), 403

    if request.content_type and "multipart/form-data" in request.content_type:
        data = request.form
        image_file = request.files.get("food_image")
    else:
        data = request.get_json(silent=True) or {}
        image_file = None

    food_name = (data.get("food_name") or "").strip()
    category = (data.get("category") or "Cooked meal").strip()
    quantity = (data.get("quantity") or "").strip()
    freshness = (data.get("freshness") or "Fresh").strip()
    packed_date = (data.get("packed_date") or "").strip()
    expiry_date = (data.get("expiry_date") or "").strip()
    location = (data.get("location") or "").strip()
    contact = (data.get("contact") or session.get("user_phone") or "").strip()
    allergens = (data.get("allergens") or "Not specified").strip() or "Not specified"
    notes = (data.get("notes") or "").strip()

    if category not in app.config["FOOD_CATEGORIES"]:
        category = "Cooked meal"
    if len(food_name) < 2:
        conn.close()
        return jsonify({"error": "Food name must be at least 2 characters."}), 400
    if not quantity:
        conn.close()
        return jsonify({"error": "Quantity is required."}), 400
    if not location:
        conn.close()
        return jsonify({"error": "Pickup location is required."}), 400
    if not contact:
        conn.close()
        return jsonify({"error": "Contact details are required for pickup coordination."}), 400

    valid_dates, date_err = validate_donation_dates(packed_date, expiry_date)
    if not valid_dates:
        conn.close()
        return jsonify({"error": date_err}), 400

    uploaded_url, upload_err = save_uploaded_image(image_file)
    if upload_err:
        conn.close()
        return jsonify({"error": upload_err}), 400

    img_url = uploaded_url or app.config["CATEGORY_IMAGES"].get(
        category, app.config["CATEGORY_IMAGES"]["Cooked meal"]
    )
    now = utc_now_iso()

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO donations (
            donor_id, food_name, category, quantity, freshness,
            packed_date, expiry_date, location, contact, allergens,
            notes, img_url, status, requested_by, admin_remarks, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', NULL, '', ?, ?)
        """,
        (
            user_id,
            food_name,
            category,
            quantity,
            freshness,
            packed_date,
            expiry_date,
            location,
            contact,
            allergens,
            notes,
            img_url,
            now,
            now,
        ),
    )
    new_id = cur.lastrowid
    notify_admins(
        conn,
        "New Donation Pending Review",
        f'{session.get("user_name")} submitted "{food_name}" ({quantity}) at {location}.',
        url_for("admin_dashboard"),
    )
    conn.commit()
    conn.close()

    return jsonify(
        {
            "id": new_id,
            "status": "Pending",
            "img_url": img_url,
            "message": "Donation submitted! Awaiting Admin approval before going live.",
        }
    ), 201


@app.route("/api/donations/<int:donation_id>", methods=["GET", "DELETE"])
@login_required
def api_donation_single(donation_id):
    conn = get_db()
    user_id = session["user_id"]
    user_role = session["user_role"]

    row = conn.execute(
        """
        SELECT d.*,
               donor.name AS donor_name,
               donor.organization AS donor_org,
               req_user.name AS requester_name,
               req_user.role AS requester_role,
               req_user.organization AS requester_org
        FROM donations d
        JOIN users donor ON donor.id = d.donor_id
        LEFT JOIN users req_user ON req_user.id = d.requested_by
        WHERE d.id = ?
        """,
        (donation_id,),
    ).fetchone()

    if not row:
        conn.close()
        return jsonify({"error": "Donation not found."}), 404

    if request.method == "GET":
        item = serialize_donation(row, conn, user_id, user_role)
        conn.close()
        if not _user_can_view_donation(item, user_id, user_role):
            return jsonify({"error": "Access denied for this donation."}), 403
        return jsonify(item)

    # DELETE: Donor can delete own Pending/Rejected donation; Admin can delete any
    if user_role != "Admin":
        if row["donor_id"] != user_id:
            conn.close()
            return jsonify({"error": "You can only delete your own donations."}), 403
        if row["status"] not in {"Pending", "Rejected"}:
            conn.close()
            return jsonify({"error": "Only Pending or Rejected donations can be deleted by the donor."}), 400

    img_url = row["img_url"]
    conn.execute("DELETE FROM donations WHERE id = ?", (donation_id,))
    conn.commit()
    conn.close()
    delete_local_upload(img_url)
    return jsonify({"message": "Donation deleted successfully."})


@app.route("/api/donations/<int:donation_id>/request", methods=["POST"])
@role_required("NGO", "Requester")
def api_request_donation(donation_id):
    data = request.get_json(silent=True) or {}
    pickup_note = (data.get("pickup_note") or "").strip()
    user_id = session["user_id"]

    conn = get_db()
    donation = conn.execute(
        "SELECT id, donor_id, food_name, status, requested_by, expiry_date FROM donations WHERE id = ?",
        (donation_id,),
    ).fetchone()

    if not donation:
        conn.close()
        return jsonify({"error": "Donation not found."}), 404

    if donation["status"] != "Approved" or donation["requested_by"] is not None:
        conn.close()
        return jsonify({"error": "This donation is not available for new pickup requests."}), 400

    if is_donation_expired(donation["expiry_date"]):
        conn.close()
        return jsonify({"error": "This donation has expired and can no longer be requested."}), 400

    existing_req = conn.execute(
        "SELECT id, status FROM donation_requests WHERE donation_id = ? AND requester_id = ?",
        (donation_id, user_id),
    ).fetchone()

    now = utc_now_iso()
    if existing_req:
        if existing_req["status"] != "Cancelled":
            conn.close()
            return jsonify(
                {"error": f"You already submitted a request ({existing_req['status']}) for this donation."}
            ), 409
        conn.execute(
            """
            UPDATE donation_requests
            SET pickup_note = ?, status = 'Pending', updated_at = ?
            WHERE id = ?
            """,
            (pickup_note, now, existing_req["id"]),
        )
        req_id = existing_req["id"]
    else:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO donation_requests (donation_id, requester_id, pickup_note, status, created_at, updated_at)
            VALUES (?, ?, ?, 'Pending', ?, ?)
            """,
            (donation_id, user_id, pickup_note, now, now),
        )
        req_id = cur.lastrowid

    notify_admins(
        conn,
        "New Pickup Request",
        f'{session.get("user_name")} ({session.get("user_role")}) requested "{donation["food_name"]}".',
        url_for("admin_dashboard"),
    )
    create_notification(
        conn,
        donation["donor_id"],
        "Pickup Request Received",
        f'{session.get("user_name")} requested to pick up "{donation["food_name"]}". Awaiting Admin confirmation.',
        url_for("donation_details_page", donation_id=donation_id),
    )
    conn.commit()
    conn.close()

    return jsonify(
        {
            "id": req_id,
            "status": "Pending",
            "message": f'Pickup request sent for "{donation["food_name"]}". Waiting for Admin approval.',
        }
    ), 201


@app.route("/api/requests/my", methods=["GET"])
@role_required("NGO", "Requester")
def api_my_requests():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT dr.id, dr.donation_id, dr.pickup_note, dr.status AS request_status, dr.created_at,
               d.food_name, d.category, d.quantity, d.freshness, d.expiry_date, d.location,
               d.img_url, d.status AS donation_status, d.requested_by, d.allergens,
               CASE WHEN dr.status = 'Approved' OR d.requested_by = dr.requester_id THEN d.contact ELSE '' END AS contact,
               donor.name AS donor_name, donor.organization AS donor_org
        FROM donation_requests dr
        JOIN donations d ON d.id = dr.donation_id
        JOIN users donor ON donor.id = d.donor_id
        WHERE dr.requester_id = ?
        ORDER BY dr.id DESC
        """,
        (session["user_id"],),
    ).fetchall()
    conn.close()

    items = []
    for r in rows:
        item = dict(r)
        item["expiry_formatted"] = format_datetime_display(item["expiry_date"])
        item["created_formatted"] = format_datetime_display(item["created_at"])
        items.append(item)
    return jsonify(items)


@app.route("/api/requests/<int:request_id>/cancel", methods=["POST"])
@role_required("NGO", "Requester")
def api_cancel_my_request(request_id):
    conn = get_db()
    req_row = conn.execute(
        "SELECT id, requester_id, status FROM donation_requests WHERE id = ?",
        (request_id,),
    ).fetchone()
    if not req_row:
        conn.close()
        return jsonify({"error": "Pickup request not found."}), 404
    if req_row["requester_id"] != session["user_id"]:
        conn.close()
        return jsonify({"error": "You can only cancel your own requests."}), 403
    if req_row["status"] != "Pending":
        conn.close()
        return jsonify({"error": "Only Pending requests can be cancelled."}), 400

    conn.execute(
        "UPDATE donation_requests SET status = 'Cancelled', updated_at = ? WHERE id = ?",
        (utc_now_iso(), request_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "Pickup request cancelled."})


@app.route("/api/donations/<int:donation_id>/complete", methods=["POST"])
@login_required
def api_complete_donation(donation_id):
    conn = get_db()
    row = conn.execute(
        "SELECT id, donor_id, requested_by, food_name, status FROM donations WHERE id = ?",
        (donation_id,),
    ).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Donation not found."}), 404

    user_id = session["user_id"]
    user_role = session["user_role"]
    if user_role != "Admin" and user_id not in {row["donor_id"], row["requested_by"]}:
        conn.close()
        return jsonify({"error": "Only the Admin, Donor, or assigned recipient can mark pickup as collected."}), 403

    if row["status"] != "Requested":
        conn.close()
        return jsonify({"error": "Only assigned ('Requested') donations can be marked as collected."}), 400

    conn.execute(
        "UPDATE donations SET status = 'Collected', updated_at = ? WHERE id = ?",
        (utc_now_iso(), donation_id),
    )
    create_notification(
        conn,
        row["donor_id"],
        "Donation Collected",
        f'"{row["food_name"]}" has been marked as collected. Thank you for fighting food waste!',
        url_for("donation_details_page", donation_id=donation_id),
    )
    if row["requested_by"]:
        create_notification(
            conn,
            row["requested_by"],
            "Pickup Completed",
            f'Pickup for "{row["food_name"]}" is marked as collected.',
            url_for("donation_details_page", donation_id=donation_id),
        )
    conn.commit()
    conn.close()
    return jsonify({"message": f'Donation "{row["food_name"]}" marked as Collected.', "status": "Collected"})


# ---------------------------------------------------------------------------
# REST API: Admin Management
# ---------------------------------------------------------------------------

@app.route("/api/admin/stats", methods=["GET"])
@admin_required
def api_admin_stats():
    conn = get_db()
    stats = {
        "total_users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "total_donors": conn.execute("SELECT COUNT(*) FROM users WHERE role = 'Donor'").fetchone()[0],
        "total_ngos": conn.execute("SELECT COUNT(*) FROM users WHERE role = 'NGO'").fetchone()[0],
        "total_requesters": conn.execute("SELECT COUNT(*) FROM users WHERE role = 'Requester'").fetchone()[0],
        "total_admins": conn.execute("SELECT COUNT(*) FROM users WHERE role = 'Admin'").fetchone()[0],
        "total_donations": conn.execute("SELECT COUNT(*) FROM donations").fetchone()[0],
        "pending_donations": conn.execute("SELECT COUNT(*) FROM donations WHERE status = 'Pending'").fetchone()[0],
        "approved_donations": conn.execute("SELECT COUNT(*) FROM donations WHERE status = 'Approved'").fetchone()[0],
        "rejected_donations": conn.execute("SELECT COUNT(*) FROM donations WHERE status = 'Rejected'").fetchone()[0],
        "requested_donations": conn.execute("SELECT COUNT(*) FROM donations WHERE status = 'Requested'").fetchone()[0],
        "collected_donations": conn.execute("SELECT COUNT(*) FROM donations WHERE status = 'Collected'").fetchone()[0],
        "total_requests": conn.execute("SELECT COUNT(*) FROM donation_requests").fetchone()[0],
        "pending_requests": conn.execute("SELECT COUNT(*) FROM donation_requests WHERE status = 'Pending'").fetchone()[0],
        "approved_requests": conn.execute("SELECT COUNT(*) FROM donation_requests WHERE status = 'Approved'").fetchone()[0],
        "total_feedback": conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0],
        "avg_rating": round(conn.execute("SELECT COALESCE(AVG(rating), 0) FROM feedback").fetchone()[0], 1),
    }
    conn.close()
    return jsonify(stats)


@app.route("/api/admin/users", methods=["GET"])
@admin_required
def api_admin_users():
    q = (request.args.get("q") or "").strip().lower()
    role = (request.args.get("role") or "").strip()

    sql = """
        SELECT id, name, email, role, phone, organization, address, is_active, created_at
        FROM users
        WHERE 1=1
    """
    params = []
    if q:
        sql += " AND (LOWER(name) LIKE ? OR LOWER(email) LIKE ? OR LOWER(organization) LIKE ?)"
        like_q = f"%{q}%"
        params.extend([like_q, like_q, like_q])
    if role and role != "All":
        sql += " AND role = ?"
        params.append(role)
    sql += " ORDER BY id DESC"

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    users = []
    for r in rows:
        u = dict(r)
        u["created_formatted"] = format_datetime_display(u["created_at"])
        users.append(u)
    return jsonify(users)


@app.route("/api/admin/users/<int:target_user_id>/toggle-status", methods=["POST"])
@admin_required
def api_admin_toggle_user(target_user_id):
    if target_user_id == session["user_id"]:
        return jsonify({"error": "You cannot deactivate your own admin account."}), 400

    conn = get_db()
    target = conn.execute(
        "SELECT id, name, role, is_active FROM users WHERE id = ?", (target_user_id,)
    ).fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "User not found."}), 404
    if target["role"] == "Admin":
        conn.close()
        return jsonify({"error": "Admin accounts cannot be deactivated here."}), 403

    new_status = 0 if target["is_active"] == 1 else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, target_user_id))
    conn.commit()
    conn.close()
    state_label = "activated" if new_status == 1 else "deactivated"
    return jsonify({"message": f'User "{target["name"]}" has been {state_label}.', "is_active": new_status})


@app.route("/api/admin/users/<int:target_user_id>", methods=["DELETE"])
@admin_required
def api_admin_delete_user(target_user_id):
    if target_user_id == session["user_id"]:
        return jsonify({"error": "You cannot delete your own admin account."}), 400

    conn = get_db()
    target = conn.execute(
        "SELECT id, name, role FROM users WHERE id = ?", (target_user_id,)
    ).fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "User not found."}), 404
    if target["role"] == "Admin":
        conn.close()
        return jsonify({"error": "Protected Admin accounts cannot be deleted."}), 403

    donor_imgs = conn.execute(
        "SELECT img_url FROM donations WHERE donor_id = ?", (target_user_id,)
    ).fetchall()
    conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
    conn.commit()
    conn.close()
    for row in donor_imgs:
        delete_local_upload(row["img_url"])
    return jsonify({"message": f'User "{target["name"]}" deleted.'})


@app.route("/api/admin/donations/<int:donation_id>/decision", methods=["POST"])
@admin_required
def api_admin_donation_decision(donation_id):
    data = request.get_json(silent=True) or {}
    decision = (data.get("decision") or "").strip()
    remarks = (data.get("remarks") or "").strip()

    if decision not in {"Approved", "Rejected"}:
        return jsonify({"error": "Decision must be Approved or Rejected."}), 400

    conn = get_db()
    row = conn.execute(
        "SELECT id, donor_id, food_name, status, requested_by FROM donations WHERE id = ?",
        (donation_id,),
    ).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Donation not found."}), 404

    if row["status"] in {"Requested", "Collected"} or row["requested_by"] is not None:
        conn.close()
        return jsonify({"error": "Cannot change status of an already assigned or collected donation."}), 400

    now = utc_now_iso()
    conn.execute(
        "UPDATE donations SET status = ?, admin_remarks = ?, updated_at = ? WHERE id = ?",
        (decision, remarks, now, donation_id),
    )

    if decision == "Rejected":
        conn.execute(
            "UPDATE donation_requests SET status = 'Declined', updated_at = ? WHERE donation_id = ? AND status = 'Pending'",
            (now, donation_id),
        )

    notif_msg = f'Your donation "{row["food_name"]}" was {decision.lower()} by Admin.'
    if remarks:
        notif_msg += f" Note: {remarks}"
    create_notification(
        conn,
        row["donor_id"],
        f"Donation {decision}",
        notif_msg,
        url_for("donation_details_page", donation_id=donation_id),
    )
    conn.commit()
    conn.close()

    return jsonify(
        {
            "message": f'Donation "{row["food_name"]}" marked as {decision}.',
            "status": decision,
        }
    )


@app.route("/api/admin/requests", methods=["GET"])
@admin_required
def api_admin_requests():
    status_filter = (request.args.get("status") or "").strip()
    role_filter = (request.args.get("role") or "").strip()
    q = (request.args.get("q") or "").strip().lower()

    sql = """
        SELECT dr.id, dr.donation_id, dr.requester_id, dr.pickup_note, dr.status, dr.created_at,
               d.food_name, d.category, d.quantity, d.location, d.status AS donation_status, d.requested_by,
               u.name AS requester_name, u.email AS requester_email, u.phone AS requester_phone,
               u.role AS requester_role, u.organization AS requester_org,
               donor.name AS donor_name
        FROM donation_requests dr
        JOIN donations d ON d.id = dr.donation_id
        JOIN users u ON u.id = dr.requester_id
        JOIN users donor ON donor.id = d.donor_id
        WHERE 1=1
    """
    params = []
    if status_filter and status_filter != "All":
        sql += " AND dr.status = ?"
        params.append(status_filter)
    if role_filter and role_filter != "All":
        sql += " AND u.role = ?"
        params.append(role_filter)
    if q:
        sql += " AND (LOWER(d.food_name) LIKE ? OR LOWER(u.name) LIKE ? OR LOWER(d.location) LIKE ?)"
        like_q = f"%{q}%"
        params.extend([like_q, like_q, like_q])
    sql += " ORDER BY dr.id DESC"

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    items = []
    for r in rows:
        item = dict(r)
        item["created_formatted"] = format_datetime_display(item["created_at"])
        items.append(item)
    return jsonify(items)


@app.route("/api/admin/requests/<int:request_id>/approve", methods=["POST"])
@admin_required
def api_admin_approve_request(request_id):
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        req_row = conn.execute(
            """
            SELECT dr.id, dr.donation_id, dr.requester_id, dr.status,
                   d.food_name, d.status AS donation_status, d.requested_by, d.location, d.donor_id,
                   u.name AS requester_name, u.role AS requester_role
            FROM donation_requests dr
            JOIN donations d ON d.id = dr.donation_id
            JOIN users u ON u.id = dr.requester_id
            WHERE dr.id = ?
            """,
            (request_id,),
        ).fetchone()

        if not req_row:
            conn.rollback()
            conn.close()
            return jsonify({"error": "Pickup request not found."}), 404

        if req_row["status"] != "Pending":
            conn.rollback()
            conn.close()
            return jsonify({"error": f"Only Pending requests can be approved (current: {req_row['status']})."}), 400

        if req_row["donation_status"] != "Approved" or req_row["requested_by"] is not None:
            conn.rollback()
            conn.close()
            return jsonify({"error": "This donation is already assigned or not in Approved status."}), 409

        donation_id = req_row["donation_id"]
        requester_id = req_row["requester_id"]
        now = utc_now_iso()

        other_pending = conn.execute(
            """
            SELECT requester_id FROM donation_requests
            WHERE donation_id = ? AND id != ? AND status = 'Pending'
            """,
            (donation_id, request_id),
        ).fetchall()

        conn.execute(
            "UPDATE donation_requests SET status = 'Approved', updated_at = ? WHERE id = ?",
            (now, request_id),
        )
        conn.execute(
            """
            UPDATE donation_requests
            SET status = 'Declined', updated_at = ?
            WHERE donation_id = ? AND id != ? AND status = 'Pending'
            """,
            (now, donation_id, request_id),
        )
        conn.execute(
            """
            UPDATE donations
            SET status = 'Requested', requested_by = ?, updated_at = ?
            WHERE id = ? AND status = 'Approved' AND requested_by IS NULL
            """,
            (requester_id, now, donation_id),
        )

        # Notifications for winner, declined requesters, and donor
        create_notification(
            conn,
            requester_id,
            "Pickup Request Approved!",
            f'Your request for "{req_row["food_name"]}" at {req_row["location"]} was approved.',
            url_for("donation_details_page", donation_id=donation_id),
        )
        create_notification(
            conn,
            req_row["donor_id"],
            "Pickup Assigned",
            f'{req_row["requester_name"]} ({req_row["requester_role"]}) was assigned to pick up "{req_row["food_name"]}".',
            url_for("donation_details_page", donation_id=donation_id),
        )
        for other in other_pending:
            create_notification(
                conn,
                other["requester_id"],
                "Pickup Request Declined",
                f'Another organization was assigned to pick up "{req_row["food_name"]}".',
                url_for("donation_details_page", donation_id=donation_id),
            )

        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        conn.close()
        return jsonify({"error": f"Database error while approving request: {exc}"}), 500

    conn.close()
    return jsonify(
        {
            "message": f'Approved {req_row["requester_name"]} to pick up "{req_row["food_name"]}" from {req_row["location"]}.'
        }
    )


@app.route("/api/admin/requests/<int:request_id>/decline", methods=["POST"])
@admin_required
def api_admin_decline_request(request_id):
    conn = get_db()
    req_row = conn.execute(
        """
        SELECT dr.id, dr.donation_id, dr.requester_id, dr.status, d.food_name
        FROM donation_requests dr
        JOIN donations d ON d.id = dr.donation_id
        WHERE dr.id = ?
        """,
        (request_id,),
    ).fetchone()
    if not req_row:
        conn.close()
        return jsonify({"error": "Pickup request not found."}), 404
    if req_row["status"] != "Pending":
        conn.close()
        return jsonify({"error": "Only Pending requests can be declined."}), 400

    conn.execute(
        "UPDATE donation_requests SET status = 'Declined', updated_at = ? WHERE id = ?",
        (utc_now_iso(), request_id),
    )
    create_notification(
        conn,
        req_row["requester_id"],
        "Pickup Request Declined",
        f'Your pickup request for "{req_row["food_name"]}" was declined by Admin.',
        url_for("donation_details_page", donation_id=req_row["donation_id"]),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "Pickup request declined."})


# ---------------------------------------------------------------------------
# REST API: Feedback System
# ---------------------------------------------------------------------------

@app.route("/api/feedback", methods=["GET", "POST"])
def api_feedback():
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute(
            """
            SELECT f.id, f.user_id, f.name, f.role, f.rating, f.message, f.is_featured, f.created_at
            FROM feedback f
            ORDER BY f.id DESC
            """
        ).fetchall()
        stats_row = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(AVG(rating), 0) AS avg_rating FROM feedback"
        ).fetchone()
        conn.close()

        items = []
        breakdown = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0}
        for r in rows:
            item = dict(r)
            item["created_formatted"] = format_datetime_display(item["created_at"])
            breakdown[item["rating"]] = breakdown.get(item["rating"], 0) + 1
            items.append(item)

        return jsonify(
            {
                "items": items,
                "total": stats_row["total"],
                "avg_rating": round(stats_row["avg_rating"], 1),
                "breakdown": breakdown,
            }
        )

    # POST requires authenticated user
    if "user_id" not in session:
        conn.close()
        return jsonify({"error": "Please log in to submit feedback."}), 401

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or session.get("user_name") or "Anonymous").strip()
    message = (data.get("message") or "").strip()
    try:
        rating = int(data.get("rating", 5))
    except (TypeError, ValueError):
        conn.close()
        return jsonify({"error": "Rating must be an integer between 1 and 5."}), 400

    if rating < 1 or rating > 5:
        conn.close()
        return jsonify({"error": "Rating must be between 1 and 5."}), 400
    if len(message) < 5:
        conn.close()
        return jsonify({"error": "Feedback message must be at least 5 characters."}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO feedback (user_id, name, role, rating, message, is_featured, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
        """,
        (session["user_id"], name, session.get("user_role", "Community"), rating, message, utc_now_iso()),
    )
    fb_id = cur.lastrowid
    conn.commit()
    conn.close()

    return jsonify({"id": fb_id, "message": "Thank you! Your feedback has been saved."}), 201


@app.route("/api/admin/feedback/<int:feedback_id>", methods=["DELETE"])
@admin_required
def api_admin_delete_feedback(feedback_id):
    conn = get_db()
    row = conn.execute("SELECT id FROM feedback WHERE id = ?", (feedback_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Feedback not found."}), 404
    conn.execute("DELETE FROM feedback WHERE id = ?", (feedback_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Feedback entry deleted."})


@app.route("/api/admin/feedback/<int:feedback_id>/toggle-featured", methods=["POST"])
@admin_required
def api_admin_toggle_feedback_featured(feedback_id):
    conn = get_db()
    row = conn.execute("SELECT id, is_featured FROM feedback WHERE id = ?", (feedback_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Feedback not found."}), 404
    new_val = 0 if row["is_featured"] == 1 else 1
    conn.execute("UPDATE feedback SET is_featured = ? WHERE id = ?", (new_val, feedback_id))
    conn.commit()
    conn.close()
    return jsonify({"message": "Feedback visibility updated.", "is_featured": new_val})


# ---------------------------------------------------------------------------
# REST API: Notifications
# ---------------------------------------------------------------------------

@app.route("/api/notifications", methods=["GET"])
@login_required
def api_notifications():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, title, message, link, is_read, created_at
        FROM notifications
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 20
        """,
        (session["user_id"],),
    ).fetchall()
    conn.close()
    items = []
    for r in rows:
        item = dict(r)
        item["created_formatted"] = format_datetime_display(item["created_at"])
        items.append(item)
    return jsonify(items)


@app.route("/api/notifications/read-all", methods=["POST"])
@login_required
def api_notifications_read_all():
    conn = get_db()
    conn.execute(
        "UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0",
        (session["user_id"],),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "All notifications marked as read."})


@app.route("/api/notifications/<int:notif_id>/read", methods=["POST"])
@login_required
def api_notification_read(notif_id):
    conn = get_db()
    conn.execute(
        "UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
        (notif_id, session["user_id"]),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "Notification marked as read."})


init_db()

if __name__ == "__main__":
    app.run(debug=True)
