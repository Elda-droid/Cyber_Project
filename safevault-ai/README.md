# SafeVault AI

SafeVault AI is a **cybersecurity-themed password manager** built with **Python Flask**, **SQLite**, **HTML5**, **CSS3**, and **vanilla JavaScript**. It demonstrates secure authentication (Werkzeug password hashing), **session-based access control**, **Fernet encryption** for stored secrets, a **password strength analyzer**, a **cryptographic generator**, and **AI-style** (rule-based, context-aware) security guidance suitable for portfolios and learning projects.

> **Disclaimer:** This is an educational demo. Do **not** store real high-value credentials without hardening (HTTPS, CSRF protection, key management, rate limiting, audits, and professional threat modeling).

---

## Features

| Area | Details |
|------|---------|
| **Accounts** | Registration, login, logout; passwords hashed with `werkzeug.security` |
| **Sessions** | Flask sessions with HTTP-only cookies, SameSite=Lax, configurable lifetime |
| **Vault** | Encrypted storage (`cryptography.Fernet`); decrypt only in authenticated views |
| **Dashboard** | Total entries, aggregate strength score, recent items, defensive tips |
| **Generator** | Strong random passwords (`secrets`) with letters, digits, and symbols |
| **Analyzer** | Length, mixed case, digits, symbols → score / level / recommendations |
| **UX** | Dark neon UI, glassmorphism, sidebar nav, copy & show/hide, search & categories |

---

## Project structure

```text
safevault-ai/
├── app.py
├── database.db          # created automatically on first run
├── requirements.txt
├── README.md
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── vault.html
│   ├── generator.html
│   └── settings.html
└── static/
    ├── style.css
    ├── script.js
    └── images/
        └── shield.svg
```

---

## Installation

**Prerequisites:** Python 3.10+ recommended.

```bash
cd safevault-ai
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### Environment variables (recommended)

| Variable | Purpose |
|----------|---------|
| `SAFEVAULT_SECRET_KEY` | Flask session signing **and** Fernet key derivation in this demo. **Change this** before any real deployment so sessions and encrypted vault data cannot be forged or decrypted by anyone who knows the default. |

Example (PowerShell):

```powershell
$env:SAFEVAULT_SECRET_KEY = "replace-with-a-long-random-string"
python app.py
```

Example (bash):

```bash
export SAFEVAULT_SECRET_KEY="replace-with-a-long-random-string"
python app.py
```

---

## Running the app

```bash
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

Alternatively:

```bash
flask --app app run
```

Initialize or reset the SQLite schema manually (optional — tables are also created on import):

```bash
flask --app app init-db
```

---

## Screenshots

Add your own screenshots here after running the app (for portfolios and competitions):

1. `docs/screenshots/home.png` — landing page with hero and threat posture panel  
2. `docs/screenshots/dashboard.png` — metrics, AI tips, and recent passwords  
3. `docs/screenshots/vault.png` — encrypted vault table with search and categories  

*(Create a `docs/screenshots/` folder and drop images in; this README section is ready for links.)*

---

## Technologies used

- **Backend:** Flask 3, Werkzeug (hashing), SQLite3  
- **Crypto:** `cryptography.Fernet` (symmetric encryption of vault secrets)  
- **Frontend:** HTML5, CSS3 (custom design — no Bootstrap), JavaScript (ES5-style IIFE for broad compatibility)  
- **Security building blocks:** Parameterized SQL, session gate for private routes, input validation helpers  

---

## Security notes (read before “production”)

- Serve **only over HTTPS** and set `SESSION_COOKIE_SECURE=True` when deployed behind TLS.  
- Add **CSRF tokens** (e.g. Flask-WTF) for all state-changing forms.  
- **Rate-limit** login and registration.  
- Store master encryption keys in a **KMS** or HSM — never commit secrets to git.  
- Consider **per-user encryption keys** derived from a master password (this demo uses a server-wide key derived from `SECRET_KEY` for simplicity).

---

## License

Educational use. Adapt with attribution for coursework, CTF write-ups, and portfolio demos.
