from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import sqlite3
import os
import base64
import secrets
import logging
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import re
from markupsafe import escape

# App configuration
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['SESSION_COOKIE_SECURE'] = True  # HTTPS only
app.config['SESSION_COOKIE_HTTPONLY'] = True  # No JavaScript access
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024  # 16KB max request size

# Enable CSRF protection
csrf = CSRFProtect(app)

# Security headers
@app.after_request
def set_security_headers(response):
    """Set security headers for all responses"""
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

# Logging configuration
logging.basicConfig(
    filename='web_password_manager.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Database configuration
DB_NAME = 'web_vault.db'

def get_db():
    """Get database connection"""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    """Initialize database schema"""
    conn = get_db()
    cursor = conn.cursor()
    
    # Users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Credentials table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS credentials (
            cred_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            service_name TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_password BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        )
    ''')
    
    # Create index
    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_credentials 
        ON credentials(user_id)
    ''')
    
    conn.commit()
    conn.close()

# Security functions
def sanitize_input(value, max_length=100):
    """Sanitize user input to prevent injection attacks"""
    if not value:
        return ""
    
    # Remove null bytes and control characters
    value = value.replace('\x00', '')
    value = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', value)
    
    # Remove path traversal attempts
    value = value.replace('..', '').replace('/', '').replace('\\', '')
    
    # Escape HTML to prevent XSS
    value = escape(value)
    
    return str(value).strip()[:max_length]

def validate_input(value, input_type):
    """Validate user input"""
    if input_type == 'username':
        if not (3 <= len(value) <= 50):
            return False, "Username must be 3-50 characters"
        if not re.match(r'^[a-zA-Z0-9_]+$', value):
            return False, "Username can only contain letters, numbers, and underscores"

    elif input_type == 'password':
        if len(value) < 12:
            return False, "Password must be at least 12 characters"
        if len(value) > 128:
            return False, "Password must be less than 128 characters"

        # Password complexity: 1 uppercase, 1 number, 1 special character
        if not re.search(r'[A-Z]', value):
            return False, "Password must contain at least one uppercase letter"
        if not re.search(r'\d', value):
            return False, "Password must contain at least one number"
        if not re.search(r'[!@#$%^&*()\-_=\+\[\]{}|;:,.<>?]', value):
            return False, "Password must contain at least one special character"

    elif input_type == 'service':
        if not (1 <= len(value) <= 100):
            return False, "Service name must be 1-100 characters"
        if not re.match(r'^[a-zA-Z0-9@._\-\s]+$', value):
            return False, "Service name contains invalid characters"

    return True, ""

def derive_encryption_key(master_password, salt):
    """Derive encryption key from master password"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,  # OWASP recommended
        backend=default_backend()
    )
    key = kdf.derive(master_password.encode())
    return base64.urlsafe_b64encode(key)

def encrypt_password(password, encryption_key):
    """Encrypt password using Fernet"""
    fernet = Fernet(encryption_key)
    return fernet.encrypt(password.encode())

def decrypt_password(encrypted_password, encryption_key):
    """Decrypt password using Fernet"""
    fernet = Fernet(encryption_key)
    return fernet.decrypt(encrypted_password).decode()

def secure_log(event, user_id, outcome, details=''):
    """Secure logging without sensitive data"""
    log_entry = {
        'event': event,
        'user_id': f'user_{user_id}' if user_id else 'anonymous',
        'timestamp': datetime.now().isoformat(),
        'outcome': outcome,
        'ip': request.remote_addr,
        'details': re.sub(r'[\n\r]', '', str(details))[:100]
    }
    logging.info(log_entry)

def check_rate_limit(username):
    """Check if user is rate-limited"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT failed_attempts, locked_until FROM users WHERE username = ?",
        (username,)
    )
    result = cursor.fetchone()
    conn.close()
    
    if not result:
        return True
    
    failed_attempts, locked_until = result['failed_attempts'], result['locked_until']
    
    if locked_until:
        lock_time = datetime.fromisoformat(locked_until)
        if datetime.now() < lock_time:
            return False
        else:
            # Clear expired lock
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET locked_until = NULL WHERE username = ?",
                (username,)
            )
            conn.commit()
            conn.close()
    
    return True

def record_failed_attempt(username):
    """Record failed login attempt"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT failed_attempts FROM users WHERE username = ?",
        (username,)
    )
    result = cursor.fetchone()
    
    if result:
        failed_attempts = result['failed_attempts'] + 1
        
        # Progressive lockout
        if failed_attempts >= 3:
            lockout_seconds = min(30 * (2 ** (failed_attempts - 3)), 7200)
            locked_until = (datetime.now() + timedelta(seconds=lockout_seconds)).isoformat()
        else:
            locked_until = None
        
        cursor.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
            (failed_attempts, locked_until, username)
        )
        conn.commit()
    
    conn.close()

def reset_failed_attempts(username):
    """Reset failed attempts on successful login"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?",
        (username,)
    )
    conn.commit()
    conn.close()

# Decorators
def login_required(f):
    """Decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    """Home page"""
    if 'user_id' in session:
        return redirect(url_for('vault'))
    return redirect(url_for('login'))


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    """Change user's master password"""
    if request.method == 'POST':
        old_password = request.form.get('old_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validate new password
        valid, msg = validate_input(new_password, 'password')
        if not valid:
            flash(msg, 'danger')
            return render_template('change_password.html')

        if new_password != confirm_password:
            flash('New passwords do not match', 'danger')
            return render_template('change_password.html')

        try:
            conn = get_db()
            cursor = conn.cursor()

            # Fetch current user
            cursor.execute(
                "SELECT password_hash, salt FROM users WHERE user_id = ?",
                (session['user_id'],)
            )
            user = cursor.fetchone()

            if not user:
                flash('User not found', 'danger')
                return redirect(url_for('logout'))

            # Verify old password
            if not check_password_hash(user['password_hash'], old_password):
                flash('Old password is incorrect', 'danger')
                return render_template('change_password.html')

            # Derive old encryption key
            old_salt = base64.b64decode(user['salt'])
            old_key = derive_encryption_key(old_password, old_salt)

            # Generate new salt and hash
            new_salt_bytes = os.urandom(32)
            new_salt = base64.b64encode(new_salt_bytes).decode()
            new_password_hash = generate_password_hash(new_password, method='pbkdf2:sha256:600000')

            # Derive new encryption key
            new_key = derive_encryption_key(new_password, new_salt_bytes)

            # Re-encrypt all credentials
            cursor.execute(
                "SELECT cred_id, encrypted_password FROM credentials WHERE user_id = ?",
                (session['user_id'],)
            )
            credentials = cursor.fetchall()

            for cred in credentials:
                decrypted = decrypt_password(cred['encrypted_password'], old_key)
                re_encrypted = encrypt_password(decrypted, new_key)
                cursor.execute(
                    "UPDATE credentials SET encrypted_password = ? WHERE cred_id = ?",
                    (re_encrypted, cred['cred_id'])
                )

            # Update user's password hash and salt
            cursor.execute(
                "UPDATE users SET password_hash = ?, salt = ? WHERE user_id = ?",
                (new_password_hash, new_salt, session['user_id'])
            )

            conn.commit()
            conn.close()

            # Update session encryption key
            session['encryption_key'] = new_key.decode()

            flash('Master password changed successfully!', 'success')
            secure_log('change_password', session['user_id'], 'success')
            return redirect(url_for('vault'))

        except Exception as e:
            flash('Failed to change password', 'danger')
            secure_log('change_password', session['user_id'], 'error', str(type(e).__name__))
            return render_template('change_password.html')

    return render_template('change_password.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', ''), 50)
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Validate inputs
        valid, msg = validate_input(username, 'username')
        if not valid:
            flash(msg, 'danger')
            secure_log('register', None, 'failed', 'invalid_username')
            return render_template('register.html')
        
        valid, msg = validate_input(password, 'password')
        if not valid:
            flash(msg, 'danger')
            secure_log('register', None, 'failed', 'invalid_password')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Passwords do not match', 'danger')
            secure_log('register', None, 'failed', 'password_mismatch')
            return render_template('register.html')
        
        try:
            conn = get_db()
            cursor = conn.cursor()
            
            # Check if user exists
            cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
            if cursor.fetchone():
                flash('Username already exists', 'danger')
                secure_log('register', None, 'failed', 'username_exists')
                conn.close()
                return render_template('register.html')
            
            # Hash password using Werkzeug (bcrypt-based)
            password_hash = generate_password_hash(password, method='pbkdf2:sha256:600000')
            salt = base64.b64encode(os.urandom(32)).decode()
            
            # Insert user
            cursor.execute(
                "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                (username, password_hash, salt)
            )
            conn.commit()
            conn.close()
            
            flash('Registration successful! Please log in.', 'success')
            secure_log('register', None, 'success', username)
            return redirect(url_for('login'))
            
        except sqlite3.Error as e:
            flash('Registration failed. Please try again.', 'danger')
            secure_log('register', None, 'error', str(type(e).__name__))
            return render_template('register.html')
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', ''), 50)
        password = request.form.get('password', '')
        
        # Validate username format
        valid, msg = validate_input(username, 'username')
        if not valid:
            flash('Invalid credentials', 'danger')
            secure_log('login', None, 'failed', 'invalid_format')
            return render_template('login.html')
        
        # Check rate limiting
        if not check_rate_limit(username):
            flash('Too many failed attempts. Please try again later.', 'danger')
            secure_log('login', None, 'blocked', 'rate_limited')
            return render_template('login.html')
        
        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT user_id, password_hash, salt FROM users WHERE username = ?",
                (username,)
            )
            user = cursor.fetchone()
            conn.close()
            
            if not user:
                flash('Invalid credentials', 'danger')
                secure_log('login', None, 'failed', 'user_not_found')
                return render_template('login.html')
            
            # Verify password
            if check_password_hash(user['password_hash'], password):
                # Successful login
                reset_failed_attempts(username)
                
                session.permanent = True
                session['user_id'] = user['user_id']
                session['username'] = username
                session['salt'] = user['salt']
                
                # Derive encryption key and store in session
                salt_bytes = base64.b64decode(user['salt'])
                encryption_key = derive_encryption_key(password, salt_bytes)
                session['encryption_key'] = encryption_key.decode()
                
                flash('Welcome back!', 'success')
                secure_log('login', user['user_id'], 'success')
                return redirect(url_for('vault'))
            else:
                # Failed login
                record_failed_attempt(username)
                flash('Invalid credentials', 'danger')
                secure_log('login', None, 'failed', 'wrong_password')
                return render_template('login.html')
                
        except Exception as e:
            flash('Login failed. Please try again.', 'danger')
            secure_log('login', None, 'error', str(type(e).__name__))
            return render_template('login.html')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    """User logout"""
    user_id = session.get('user_id')
    session.clear()
    flash('You have been logged out', 'info')
    secure_log('logout', user_id, 'success')
    return redirect(url_for('login'))

@app.route('/vault')
@login_required
def vault():
    """Main vault page - list all credentials"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT cred_id, service_name, username, created_at FROM credentials WHERE user_id = ? ORDER BY service_name",
            (session['user_id'],)
        )
        credentials = cursor.fetchall()
        conn.close()
        
        secure_log('view_vault', session['user_id'], 'success', f'count:{len(credentials)}')
        return render_template('vault.html', credentials=credentials)
        
    except sqlite3.Error as e:
        flash('Failed to load credentials', 'danger')
        secure_log('view_vault', session['user_id'], 'error', str(type(e).__name__))
        return render_template('vault.html', credentials=[])

@app.errorhandler(404)
def page_not_found(e):
    return render_template("error.html", error_message="Page not found (404)"), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template("error.html", error_message="Internal server error (500)"), 500

@app.route('/add', methods=['GET', 'POST'])
@login_required
def add_credential():
    """Add new credential"""
    if request.method == 'POST':
        service = sanitize_input(request.form.get('service', ''), 100)
        username = sanitize_input(request.form.get('username', ''), 100)
        password = request.form.get('password', '')
        
        # Validate inputs
        valid, msg = validate_input(service, 'service')
        if not valid:
            flash(msg, 'danger')
            return render_template('add.html')
        
        if not username or len(username) < 1:
            flash('Username is required', 'danger')
            return render_template('add.html')
        
        valid, msg = validate_input(password, 'password')
        if not valid:
            flash(msg, 'danger')
            return render_template('add.html')
        
        try:
            # Encrypt password
            encryption_key = session['encryption_key'].encode()
            encrypted_password = encrypt_password(password, encryption_key)
            
            # Store in database
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO credentials (user_id, service_name, username, encrypted_password) VALUES (?, ?, ?, ?)",
                (session['user_id'], service, username, encrypted_password)
            )
            conn.commit()
            conn.close()
            
            flash('Credential added successfully!', 'success')
            secure_log('add_credential', session['user_id'], 'success')
            return redirect(url_for('vault'))
            
        except sqlite3.Error as e:
            flash('Failed to add credential', 'danger')
            secure_log('add_credential', session['user_id'], 'error', str(type(e).__name__))
            return render_template('add.html')
    
    return render_template('add.html')

@app.route('/view/<int:cred_id>')
@login_required
def view_credential(cred_id):
    """View specific credential with password"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT service_name, username, encrypted_password FROM credentials WHERE cred_id = ? AND user_id = ?",
            (cred_id, session['user_id'])
        )
        credential = cursor.fetchone()
        conn.close()
        
        if not credential:
            flash('Credential not found', 'danger')
            secure_log('view_credential', session['user_id'], 'failed', 'not_found')
            return redirect(url_for('vault'))
        
        # Decrypt password
        encryption_key = session['encryption_key'].encode()
        decrypted_password = decrypt_password(credential['encrypted_password'], encryption_key)
        
        secure_log('view_credential', session['user_id'], 'success', f'cred_id:{cred_id}')
        return render_template('view.html', 
                             service=credential['service_name'],
                             username=credential['username'],
                             password=decrypted_password,
                             cred_id=cred_id)
        
    except Exception as e:
        flash('Failed to decrypt credential', 'danger')
        secure_log('view_credential', session['user_id'], 'error', str(type(e).__name__))
        return redirect(url_for('vault'))

@app.route('/delete/<int:cred_id>', methods=['POST'])
@login_required
def delete_credential(cred_id):
    """Delete credential"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM credentials WHERE cred_id = ? AND user_id = ?",
            (cred_id, session['user_id'])
        )
        
        if cursor.rowcount > 0:
            conn.commit()
            flash('Credential deleted successfully', 'success')
            secure_log('delete_credential', session['user_id'], 'success', f'cred_id:{cred_id}')
        else:
            flash('Credential not found', 'danger')
            secure_log('delete_credential', session['user_id'], 'failed', 'not_found')
        
        conn.close()
        
    except sqlite3.Error as e:
        flash('Failed to delete credential', 'danger')
        secure_log('delete_credential', session['user_id'], 'error', str(type(e).__name__))
    
    return redirect(url_for('vault'))

@app.route('/generate-password')
@login_required
def generate_password():
    """Generate a strong password"""
    lowercase = 'abcdefghijklmnopqrstuvwxyz'
    uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    digits = '0123456789'
    special = '!@#$%^&*()-_=+[]{}|;:,.<>?'
    
    # Guarantee complexity
    password = [
        secrets.choice(lowercase),
        secrets.choice(uppercase),
        secrets.choice(digits),
        secrets.choice(special)
    ]
    
    # Fill the rest
    all_chars = lowercase + uppercase + digits + special
    password.extend(secrets.choice(all_chars) for _ in range(12))
    
    # Shuffle
    import random
    random.SystemRandom().shuffle(password)
    
    return jsonify({'password': ''.join(password)})

if __name__ == '__main__':
    init_db()
    # For development only - use production WSGI server for deployment
    app.run(debug=False, host='127.0.0.1', port=5000, ssl_context='adhoc')