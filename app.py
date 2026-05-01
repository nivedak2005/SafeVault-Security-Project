from flask import Flask, request, jsonify
import sqlite3
import hashlib
from functools import wraps

app = Flask(__name__)

# --- DATABASE SETUP ---
def init_db():
    conn = sqlite3.connect('safevault.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS vault_data 
                 (id INTEGER PRIMARY KEY, user_id INTEGER, secret_note TEXT)''')
    
    # Initialize with default data if empty
    c.execute("SELECT * FROM users WHERE username='admin'")
    if not c.fetchone():
        c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                  ('admin', hashlib.sha256('admin123'.encode()).hexdigest(), 'admin'))
        c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                  ('user1', hashlib.sha256('password123'.encode()).hexdigest(), 'user'))
    conn.commit()
    conn.close()

# --- AUTHENTICATION MIDDLEWARE ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return jsonify({"message": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated_function

def check_auth(username, password):
    conn = sqlite3.connect('safevault.db')
    c = conn.cursor()
    hashed_pw = hashlib.sha256(password.encode()).hexdigest()
    # SECURE: Using parameterized queries to prevent SQL Injection
    c.execute("SELECT role FROM users WHERE username=? AND password=?", (username, hashed_pw))
    user = c.fetchone()
    conn.close()
    return True if user else False

# --- ROUTES ---

@app.route('/')
def index():
    return "SafeVault API is Running. Use /vault with Basic Auth."

@app.route('/vault', methods=['GET'])
@login_required
def get_vault():
    username = request.authorization.username
    conn = sqlite3.connect('safevault.db')
    c = conn.cursor()
    # SECURE: Prevent unauthorized access by filtering by user
    c.execute("SELECT secret_note FROM vault_data JOIN users ON users.id = vault_data.user_id WHERE users.username=?", (username,))
    notes = c.fetchall()
    conn.close()
    return jsonify({"notes": [n[0] for n in notes]})

@app.route('/admin/delete', methods=['POST'])
@login_required
def admin_delete():
    # RBAC: Role-Based Access Control
    username = request.authorization.username
    conn = sqlite3.connect('safevault.db')
    c = conn.cursor()
    c.execute("SELECT role FROM users WHERE username=?", (username,))
    role_row = c.fetchone()
    
    if not role_row or role_row[0] != 'admin':
        return jsonify({"message": "Access Denied: Admins only"}), 403
    
    # SECURE: Input Validation
    data = request.get_json()
    note_id = data.get('id') if data else None
    if not isinstance(note_id, int):
        return jsonify({"message": "Invalid ID format"}), 400
        
    c.execute("DELETE FROM vault_data WHERE id=?", (note_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Record deleted successfully"})

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
