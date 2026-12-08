
import re
from email_validator import validate_email, EmailNotValidError
from flask_wtf.csrf import CSRFProtect
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import mysql.connector

from config import Config
from db import get_db_connection

app = Flask(__name__)
app.config["SECRET_KEY"] = Config.SECRET_KEY

# Session Security
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

csrf = CSRFProtect(app)
@app.route("/logout")

# INPUT VALIDATION FUNCTIONS

def validate_name(name):
    return (
        len(name) >= 3
        and len(name) <= 50
        and re.fullmatch(r"[A-Za-z ]+", name) is not None
    )


def validate_email_address(email):
    try:
        validate_email(email, check_deliverability=False)
        return True
    except EmailNotValidError:
        return False


def validate_phone(phone):
    return re.fullmatch(r"[6-9][0-9]{9}", phone) is not None


def validate_password(password):
    return (
        len(password) >= 8
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"[0-9]", password)
    )


# -----------------------------------
# LOGIN REQUIRED DECORATOR
# -----------------------------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# -----------------------------------
# ROLE REQUIRED DECORATOR
# -----------------------------------

def role_required(required_role):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please login first.", "warning")
                return redirect(url_for("login"))

            if session.get("role") != required_role:
                flash("You are not authorized to access this page.", "danger")
                return redirect(url_for("index"))

            return function(*args, **kwargs)

        return wrapper
    return decorator


# -----------------------------------
# HOME PAGE
# -----------------------------------

@app.route("/")
def index():
    if session.get("role") == "student":
        return redirect(url_for("student_dashboard"))

    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))

    return render_template("index.html")


# -----------------------------------
# STUDENT REGISTRATION
# -----------------------------------


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Required field validation
        if not name or not email or not password:
            flash("Please fill all required fields.", "danger")
            return render_template("register.html")

        # Name validation
        if not validate_name(name):
            flash("Name must contain 3-50 letters and spaces only.", "danger")
            return render_template("register.html")

        # Email validation
        if not validate_email_address(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html")

        # Phone validation (optional)
        if phone and not validate_phone(phone):
            flash("Please enter a valid 10-digit Indian mobile number.", "danger")
            return render_template("register.html")

        # Password validation
        if not validate_password(password):
            flash(
                "Password must contain at least 8 characters, "
                "one uppercase letter, one lowercase letter and one number.",
                "danger"
            )
            return render_template("register.html")

        # Confirm password validation
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        hashed_password = generate_password_hash(password)

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed. Please try again.", "danger")
            return render_template("register.html")

        cursor = None

        try:
            cursor = connection.cursor()

            query = """
                INSERT INTO users (name, email, password, phone, role)
                VALUES (%s, %s, %s, %s, 'student')
            """

            cursor.execute(
                query,
                (name, email, hashed_password, phone or None)
            )

            connection.commit()

            flash("Registration successful! Please login.", "success")
            return redirect(url_for("login"))

        except mysql.connector.IntegrityError:
            connection.rollback()
            flash("This email address is already registered.", "danger")

        except mysql.connector.Error as error:
            connection.rollback()
            print("Registration Error:", error)
            flash("Something went wrong during registration.", "danger")

        finally:
            if cursor:
                cursor.close()
            connection.close()

    return render_template("register.html")



# -----------------------------------
# LOGIN
# -----------------------------------


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        # Required field validation
        if not email or not password:
            flash("Enter your email and password.", "danger")
            return render_template("login.html")

        # Email validation
        if not validate_email_address(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("login.html")

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed. Please try again.", "danger")
            return render_template("login.html")

        cursor = None

        try:
            cursor = connection.cursor(dictionary=True)

            query = """
                SELECT id, name, email, password, role
                FROM users
                WHERE email = %s
            """

            cursor.execute(query, (email,))
            user = cursor.fetchone()

            if user and check_password_hash(user["password"], password):

                session.clear()

                session["user_id"] = user["id"]
                session["name"] = user["name"]
                session["email"] = user["email"]
                session["role"] = user["role"]

                flash("Welcome, " + user["name"] + "!", "success")

                if user["role"] == "admin":
                    return redirect(url_for("admin_dashboard"))

                return redirect(url_for("student_dashboard"))

            flash("Invalid email or password.", "danger")

        except mysql.connector.Error as error:
            print("Login Error:", error)
            flash("Something went wrong during login.", "danger")

        finally:
            if cursor:
                cursor.close()
            connection.close()

    return render_template("login.html")


# -----------------------------------
# STUDENT DASHBOARD
# -----------------------------------

@app.route("/student/dashboard")
@login_required
@role_required("student")
def student_dashboard():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return render_template("student/dashboard.html")

    cursor = connection.cursor(dictionary=True)

    student_id = session["user_id"]

    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(status = 'Pending') AS pending,
            SUM(status = 'In Progress') AS in_progress,
            SUM(status = 'Resolved') AS resolved
        FROM complaints
        WHERE student_id = %s
    """, (student_id,))

    stats = cursor.fetchone()

    cursor.execute("""
        SELECT
            c.id,
            c.title,
            c.status,
            c.priority,
            c.created_at,
            cc.name AS category
        FROM complaints c
        JOIN complaint_categories cc
            ON c.category_id = cc.id
        WHERE c.student_id = %s
        ORDER BY c.created_at DESC
        LIMIT 5
    """, (student_id,))

    recent_complaints = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "student/dashboard.html",
        stats=stats,
        recent_complaints=recent_complaints
    )

# -----------------------------------
# STUDENT complaint
# -----------------------------------



@app.route("/student/submit-complaint", methods=["GET", "POST"])
@login_required
@role_required("student")
def submit_complaint():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("student_dashboard"))

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        if request.method == "POST":

            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            category_id = request.form.get("category_id", "").strip()
            priority = request.form.get("priority", "Medium")

            # Required field validation
            if not title or not description or not category_id:
                flash("Please fill in all required fields.", "danger")

            # Title validation
            elif len(title) > 150:
                flash("Complaint title cannot exceed 150 characters.", "danger")

            # Description validation
            elif len(description) < 10 or len(description) > 2000:
                flash(
                    "Description must contain 10-2000 characters.",
                    "danger"
                )

            # Category ID validation
            elif not category_id.isdigit() or int(category_id) <= 0:
                flash("Please select a valid complaint category.", "danger")

            # Priority validation
            elif priority not in ["Low", "Medium", "High"]:
                flash("Invalid priority selected.", "danger")

            else:

                # Verify category exists and is active
                cursor.execute("""
                    SELECT id
                    FROM complaint_categories
                    WHERE id = %s AND is_active = TRUE
                """, (int(category_id),))

                category = cursor.fetchone()

                if not category:
                    flash("Selected category is not available.", "danger")

                else:
                    cursor.execute("""
                        INSERT INTO complaints
                        (student_id, category_id, title, description, priority)
                        VALUES (%s, %s, %s, %s, %s)
                    """, (
                        session["user_id"],
                        int(category_id),
                        title,
                        description,
                        priority
                    ))

                    connection.commit()

                    flash("Complaint submitted successfully!", "success")
                    return redirect(url_for("student_dashboard"))

        # Load active categories
        cursor.execute("""
            SELECT id, name
            FROM complaint_categories
            WHERE is_active = TRUE
            ORDER BY name
        """)

        categories = cursor.fetchall()

        return render_template(
            "student/submit_complaint.html",
            categories=categories
        )

    except mysql.connector.Error as error:
        connection.rollback()
        print("Complaint Error:", error)
        flash("Unable to submit complaint. Please try again.", "danger")

        return redirect(url_for("student_dashboard"))

    finally:
        if cursor:
            cursor.close()

        connection.close()



# -----------------------------------
# STUDENT - MY COMPLAINTS
# -----------------------------------

@app.route("/student/my-complaints")
@login_required
@role_required("student")
def my_complaints():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            c.id,
            c.title,
            c.priority,
            c.status,
            c.created_at,
            cc.name AS category
        FROM complaints c
        JOIN complaint_categories cc
            ON c.category_id = cc.id
        WHERE c.student_id = %s
        ORDER BY c.created_at DESC
    """, (session["user_id"],))

    complaints = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "student/my_complaints.html",
        complaints=complaints
    )


# -----------------------------------
# STUDENT - COMPLAINT DETAILS
# -----------------------------------

@app.route("/student/complaint/<int:complaint_id>")
@login_required
@role_required("student")
def complaint_detail(complaint_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("my_complaints"))

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            c.id,
            c.title,
            c.description,
            c.priority,
            c.status,
            c.admin_remark,
            c.created_at,
            c.updated_at,
            cc.name AS category
        FROM complaints c
        JOIN complaint_categories cc
            ON c.category_id = cc.id
        WHERE c.id = %s AND c.student_id = %s
    """, (complaint_id, session["user_id"]))

    complaint = cursor.fetchone()

    if complaint is None:
        cursor.close()
        connection.close()
        flash("Complaint not found.", "danger")
        return redirect(url_for("my_complaints"))

    cursor.execute("""
        SELECT
            ch.old_status,
            ch.new_status,
            ch.remark,
            ch.changed_at,
            u.name AS changed_by_name
        FROM complaint_history ch
        LEFT JOIN users u
            ON ch.changed_by = u.id
        WHERE ch.complaint_id = %s
        ORDER BY ch.changed_at DESC
    """, (complaint_id,))

    history = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "student/complaint_detail.html",
        complaint=complaint,
        history=history
    )





# -----------------------------------
# ADMIN DASHBOARD
# -----------------------------------

@app.route("/admin/dashboard")
@login_required
@role_required("admin")
def admin_dashboard():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return render_template("admin/dashboard.html")

    cursor = connection.cursor(dictionary=True)

    # Complaint Statistics
    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(status = 'Pending'), 0) AS pending,
            COALESCE(SUM(status = 'In Progress'), 0) AS in_progress,
            COALESCE(SUM(status = 'Resolved'), 0) AS resolved,
            COALESCE(SUM(status = 'Rejected'), 0) AS rejected
        FROM complaints
    """)

    stats = cursor.fetchone()

    # Total Registered Students
    cursor.execute("""
        SELECT COUNT(*) AS total_students
        FROM users
        WHERE role = 'student'
    """)

    student_count = cursor.fetchone()

    # Recent Complaints
    cursor.execute("""
        SELECT
            c.id,
            c.title,
            c.status,
            c.priority,
            c.created_at,
            u.name AS student_name,
            cc.name AS category
        FROM complaints c
        JOIN users u ON c.student_id = u.id
        JOIN complaint_categories cc ON c.category_id = cc.id
        ORDER BY c.created_at DESC
        LIMIT 5
    """)

    recent_complaints = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "admin/dashboard.html",
        stats=stats,
        student_count=student_count,
        recent_complaints=recent_complaints
    )


# -----------------------------------
# ADMIN - MANAGE COMPLAINTS
# -----------------------------------

@app.route("/admin/complaints")
@login_required
@role_required("admin")
def admin_complaints():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    status = request.args.get("status", "").strip()
    search = request.args.get("search", "").strip()

    query = """
        SELECT
            c.id,
            c.title,
            c.priority,
            c.status,
            c.created_at,
            u.name AS student_name,
            u.email AS student_email,
            cc.name AS category
        FROM complaints c
        JOIN users u ON c.student_id = u.id
        JOIN complaint_categories cc ON c.category_id = cc.id
        WHERE 1=1
    """

    params = []

    if status in ["Pending", "In Progress", "Resolved", "Rejected"]:
        query += " AND c.status = %s"
        params.append(status)

    if search:
        query += """
            AND (
                c.title LIKE %s
                OR u.name LIKE %s
                OR u.email LIKE %s
            )
        """
        search_value = f"%{search}%"
        params.extend([search_value, search_value, search_value])

    query += " ORDER BY c.created_at DESC"

    cursor.execute(query, tuple(params))

    complaints = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "admin/complaints.html",
        complaints=complaints,
        selected_status=status,
        search=search
    )


# -----------------------------------
# ADMIN - COMPLAINT DETAILS
# -----------------------------------


@app.route("/admin/complaint/<int:complaint_id>", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_complaint_detail(complaint_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("admin_complaints"))

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        # Check whether complaint exists
        cursor.execute("""
            SELECT
                c.*,
                u.name AS student_name,
                u.email AS student_email,
                cc.name AS category
            FROM complaints c
            JOIN users u ON c.student_id = u.id
            JOIN complaint_categories cc ON c.category_id = cc.id
            WHERE c.id = %s
        """, (complaint_id,))

        complaint = cursor.fetchone()

        if complaint is None:
            flash("Complaint not found.", "danger")
            return redirect(url_for("admin_complaints"))

        if request.method == "POST":

            new_status = request.form.get("status", "").strip()
            remark = request.form.get("remark", "").strip()

            valid_statuses = [
                "Pending",
                "In Progress",
                "Resolved",
                "Rejected"
            ]

            # Status validation
            if new_status not in valid_statuses:
                flash("Invalid complaint status.", "danger")

            # Remark validation
            elif len(remark) > 1000:
                flash("Admin remark cannot exceed 1000 characters.", "danger")

            else:

                old_status = complaint["status"]

                cursor.execute("""
                    UPDATE complaints
                    SET status = %s,
                        admin_remark = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                """, (new_status, remark, complaint_id))

                # Save complaint history
                if old_status != new_status or remark:
                    cursor.execute("""
                        INSERT INTO complaint_history
                        (complaint_id, old_status, new_status,
                         remark, changed_by)
                        VALUES (%s, %s, %s, %s, %s)
                    """, (
                        complaint_id,
                        old_status,
                        new_status,
                        remark,
                        session["user_id"]
                    ))

                connection.commit()

                flash("Complaint updated successfully!", "success")

                return redirect(
                    url_for(
                        "admin_complaint_detail",
                        complaint_id=complaint_id
                    )
                )

        return render_template(
            "admin/complaint_detail.html",
            complaint=complaint
        )

    except mysql.connector.Error as error:
        connection.rollback()
        print("Update Complaint Error:", error)
        flash("Unable to update complaint.", "danger")

        return redirect(
            url_for(
                "admin_complaint_detail",
                complaint_id=complaint_id
            )
        )

    finally:
        if cursor:
            cursor.close()

        connection.close()


# -----------------------------------
# ADMIN - REPORTS
# -----------------------------------

@app.route("/admin/reports")
@login_required
@role_required("admin")
def admin_reports():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    # 1. Overall Complaint Summary
    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(status = 'Pending'), 0) AS pending,
            COALESCE(SUM(status = 'In Progress'), 0) AS in_progress,
            COALESCE(SUM(status = 'Resolved'), 0) AS resolved,
            COALESCE(SUM(status = 'Rejected'), 0) AS rejected
        FROM complaints
    """)

    summary = cursor.fetchone()

    # 2. Status-wise Report
    cursor.execute("""
        SELECT status, COUNT(*) AS total
        FROM complaints
        GROUP BY status
        ORDER BY total DESC
    """)

    status_report = cursor.fetchall()

    # 3. Category-wise Report
    cursor.execute("""
        SELECT
            cc.name AS category,
            COUNT(c.id) AS total
        FROM complaint_categories cc
        LEFT JOIN complaints c
            ON cc.id = c.category_id
        GROUP BY cc.id, cc.name
        ORDER BY total DESC
    """)

    category_report = cursor.fetchall()

    # 4. Date-wise Report
    cursor.execute("""
        SELECT
            DATE(created_at) AS complaint_date,
            COUNT(*) AS total
        FROM complaints
        GROUP BY DATE(created_at)
        ORDER BY complaint_date DESC
    """)

    date_report = cursor.fetchall()

    # 5. Student-wise Report
    cursor.execute("""
        SELECT
            u.name AS student_name,
            u.email AS student_email,
            COUNT(c.id) AS total_complaints
        FROM users u
        LEFT JOIN complaints c
            ON u.id = c.student_id
        WHERE u.role = 'student'
        GROUP BY u.id, u.name, u.email
        ORDER BY total_complaints DESC
    """)

    student_report = cursor.fetchall()

    # 6. Resolved Complaints Report
    cursor.execute("""
        SELECT
            c.id,
            c.title,
            c.priority,
            c.updated_at,
            u.name AS student_name,
            cc.name AS category
        FROM complaints c
        JOIN users u
            ON c.student_id = u.id
        JOIN complaint_categories cc
            ON c.category_id = cc.id
        WHERE c.status = 'Resolved'
        ORDER BY c.updated_at DESC
    """)

    resolved_report = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "admin/reports.html",
        summary=summary,
        status_report=status_report,
        category_report=category_report,
        date_report=date_report,
        student_report=student_report,
        resolved_report=resolved_report
    )



# -----------------------------------
# LOGOUT
# -----------------------------------


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))


# -----------------------------------
# RUN APPLICATION
# -----------------------------------

if __name__ == "__main__":
    app.run(debug=True)
