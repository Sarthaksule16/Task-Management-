# app.py
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from config import SECRET_KEY
from db import get_db
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = SECRET_KEY

# ======================
# PASSWORD HASHING (Run Once After DB Setup)
# ======================
def hash_admin_passwords():
    db = get_db()
    if not db:
        print("❌ Cannot hash passwords: DB connection failed")
        return

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT admin_id, password FROM admins")
    users = cursor.fetchall()

    for user in users:
        if not user["password"].startswith("pbkdf2"):  # Only hash if not already hashed
            hashed = generate_password_hash(user["password"])
            cursor.execute(
                "UPDATE admins SET password=%s WHERE admin_id=%s",
                (hashed, user["admin_id"])
            )

    db.commit()
    cursor.close()
    db.close()
    print("✅ All admin passwords hashed successfully")

# Uncomment and run once after SQL setup, then comment out
hash_admin_passwords()

# ======================
# ROUTES
# ======================
@app.route("/")
def home():
    return "✅ Flask EMS server is running 🚀"

@app.route("/test-db")
def test_db():
    db = get_db()
    if db:
        db.close()
        return "✅ MySQL connection is WORKING"
    return "❌ MySQL connection FAILED"

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400

    db = get_db()
    if not db:
        return jsonify({"error": "Database connection failed"}), 500

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT admin_id, full_name, password, role FROM admins WHERE email = %s", (email,))
    user = cursor.fetchone()
    cursor.close()
    db.close()

    if user and check_password_hash(user["password"], password):
        return jsonify({
            "message": "Login successful",
            "user": {
                "id": user["admin_id"],
                "name": user["full_name"],
                "role": user["role"]
            }
        }), 200
    return jsonify({"error": "Invalid credentials"}), 401

@app.route("/departments")
def get_departments():
    db = get_db()
    if not db:
        return jsonify({"error": "Database connection failed"}), 500

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT * FROM departments")
    departments = cursor.fetchall()
    cursor.close()
    db.close()
    return jsonify(departments), 200

@app.route("/projects")
def get_projects():
    db = get_db()
    if not db:
        return jsonify({"error": "Database connection failed"}), 500

    cursor = db.cursor(dictionary=True)
    cursor.execute("""
        SELECT p.project_id, p.project_name, a.full_name AS project_manager, p.start_date
        FROM projects p
        LEFT JOIN admins a ON p.pm_id = a.admin_id
    """)
    projects = cursor.fetchall()
    cursor.close()
    db.close()
    return jsonify(projects), 200

@app.route("/admins")
def get_admins():
    db = get_db()
    if not db:
        return jsonify({"error": "Database connection failed"}), 500

    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT admin_id, full_name, email, role, created_at FROM admins")  # Exclude password
    admins = cursor.fetchall()
    cursor.close()
    db.close()
    return jsonify(admins), 200

# ======================
# MAIN
# ======================
if __name__ == "__main__":
    app.run(debug=True)