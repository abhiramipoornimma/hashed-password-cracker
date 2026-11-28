# Hashed Password Cracker (Educational)

A Flask-based cybersecurity learning project for demonstrating:
- password hashing
- dictionary-based hash cracking
- password strength analysis
- secure password generation
- basic user/admin dashboards with logs and crack statistics

This project is intended for educational and controlled lab use only.

## Features

- User registration and login
- Admin login and dashboard metrics
- Hash generator (`md5`, `sha1`, `sha256`)
- Password strength checker
- Secure password generator
- Hash cracking with uploaded/custom wordlist
- Crack attempt tracking and login logs (SQLite)

## Tech Stack

- Python 3
- Flask
- Werkzeug
- SQLite
- HTML/CSS/Bootstrap

## Project Structure

```text
CHIMERA/
|-- app.py
|-- requirements.txt
|-- database.db
|-- templates/
|-- static/
|-- uploads/
`-- wordlists/
```

## Installation

1. Clone or open the project folder.
2. Create and activate a virtual environment.
3. Install dependencies.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### macOS/Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run the App

From `CHIMERA`:

```bash
python app.py
```

Then open:
- `http://127.0.0.1:5000/`

## Default Admin Account

The app creates a default admin on first run:
- Username: `admin`
- Password: `admin123`

Change this for any non-lab environment.

## Notes

- Uploaded wordlists are stored in `uploads/`.
- Database file is `database.db`.
- This is a teaching project; do not use it to target systems without permission.
