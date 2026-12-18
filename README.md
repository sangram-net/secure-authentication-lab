
# Secure Authentication Lab

A beginner-friendly Flask authentication system demonstrating
secure authentication and defensive web application practices.

## Features

- User registration and login
- Scrypt password hashing
- SQLite database
- Parameterized SQL queries
- Server-side input validation
- CSRF protection
- Login rate limiting
- HTTPOnly and SameSite session cookies
- Session expiration
- Logout functionality
- Generic authentication error messages

## Technologies

- Python
- Flask
- Flask-Limiter
- Flask-WTF
- SQLite
- Werkzeug
- HTML and CSS

## Installation

```bash
git clone YOUR_REPOSITORY_URL
cd secure-authentication-lab

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

## Run

```bash
python app.py
```

Open http://127.0.0.1:5000

## Security Testing

| Test | Expected result |
|---|---|
| Successful registration | 302 |
| Successful login | 302 |
| Invalid login | 401 |
| Missing CSRF token | 400 |
| Excessive login attempts | 429 |
| Dashboard after logout | Redirect to login |
| Password storage | Scrypt hash |

## Important Security Notes

- Flask's default session is signed client-side storage,
  not a server-side session store.
- The rate limiter currently uses in-memory storage.
- Secure cookies must be enabled when deployed over HTTPS.
- The built-in Flask server is intended for local development.

## Author
Sangram
