# Web Password Manager

A secure, browser-based password manager built with **Flask** and **SQLite**. Users can safely store, retrieve, and manage credentials for various services. The application includes strong encryption, password hashing, CSRF protection, and other security best practices.

---

## Features

- **User Authentication**
  - Registration and login with secure password hashing (`pbkdf2:sha256` with 600,000 iterations)
  - Rate limiting and progressive lockout after failed login attempts

- **Credential Vault**
  - Store credentials securely with **Fernet encryption**
  - View, add, and delete service credentials
  - Re-encrypt credentials when the master password changes

- **Security Measures**
  - CSRF protection using **Flask-WTF**
  - Session security with `Secure`, `HttpOnly`, and `SameSite` flags
  - Content Security Policy (CSP) and HTTP security headers
  - Input sanitization and validation to prevent XSS and injection attacks
  - Password generator ensuring strong complexity
  - Maximum request size limit

- **Logging**
  - Secure logging of events (without sensitive data) for monitoring and auditing

---

## Requirements

- Python 3.9 or higher
- Dependencies listed in `requirements.txt` (install with `pip install -r requirements.txt`)
- No external database needed (uses SQLite)

---

## Installation & Running

1. Extract the ZIP file to a folder.

2. Open a terminal/command prompt in that folder.



 ## Install Dependencies

```bash
 pip install -r requirements.txt
```

 ## Run the application

```bash
 python app.py
```

The app runs on https://127.0.0.1:5000
 with HTTPS enabled for local testing.
