from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
from typing import Any
import uuid

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).parent
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = BASE_DIR / "digifort.db"

CATEGORIES = [
    "Femmes",
    "Chaussures",
    "Hommes",
    "Enfants",
    "Bijoux et accessoires",
    "Lingeries et vêtements de nuit",
    "Autres",
]

# En production, définissez obligatoirement DIGIFORT_ADMIN_PASSWORD et DIGIFORT_SECRET_KEY
SECRET_KEY = os.getenv("DIGIFORT_SECRET_KEY") or secrets.token_hex(32)
ADMIN_PASSWORD = os.getenv("DIGIFORT_ADMIN_PASSWORD", "admin123")
SESSION_TTL_SECONDS = int(os.getenv("DIGIFORT_SESSION_TTL", str(60 * 60 * 24 * 7)))
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 Mo

ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv("DIGIFORT_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000").split(",")
    if o.strip()
]

# Rate limit simple en mémoire: clé -> liste de timestamps
RATE_BUCKETS: dict[str, list[float]] = {}
# Sessions admin révocables/expirables: token -> expires_at
ADMIN_SESSIONS: dict[str, float] = {}


def check_rate_limit(key: str, limit: int = 15, window_sec: int = 60) -> None:
    now = time.time()
    bucket = [t for t in RATE_BUCKETS.get(key, []) if now - t < window_sec]
    if len(bucket) >= limit:
        raise HTTPException(status_code=429, detail="Trop de tentatives. Réessayez plus tard.")
    bucket.append(now)
    RATE_BUCKETS[key] = bucket


def arrondir_fcfa(val: Decimal) -> int:
    return int(val.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def hash_mot_de_passe(mot_de_passe: str) -> str:
    sel = secrets.token_hex(16)
    iterations = 200_000
    dk = hashlib.pbkdf2_hmac("sha256", mot_de_passe.encode("utf-8"), sel.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${sel}${dk.hex()}"


def verifier_mot_de_passe(mot_de_passe: str, stocke: str) -> bool:
    try:
        algo, iter_s, sel, digest_hex = stocke.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        dk = hashlib.pbkdf2_hmac("sha256", mot_de_passe.encode("utf-8"), sel.encode("utf-8"), iterations)
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def hash_token(token: str) -> str:
    return hmac.new(SECRET_KEY.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()


def detect_image_type(data: bytes) -> tuple[str, str] | None:
    """Retourne (extension, mime) selon la signature réelle du fichier."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return (".png", "image/png")
    if data.startswith(b"\xff\xd8\xff"):
        return (".jpg", "image/jpeg")
    if data.startswith((b"GIF87a", b"GIF89a")):
        return (".gif", "image/gif")
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return (".webp", "image/webp")
    return None


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS produits (
                sku TEXT PRIMARY KEY,
                nom TEXT NOT NULL,
                prix INTEGER NOT NULL,
                stock INTEGER NOT NULL,
                categorie TEXT NOT NULL,
                image_url TEXT DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS utilisateurs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nom TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                token_hash TEXT,
                token_expires_at REAL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS parametres_utilisateur (
                user_id INTEGER PRIMARY KEY,
                lieu_residence TEXT DEFAULT 'Pointe-Noire',
                langue TEXT DEFAULT 'fr',
                circulation TEXT DEFAULT 'moto',
                adresses_json TEXT DEFAULT '[]',
                paiements_json TEXT DEFAULT '[]',
                contacts_prefs_json TEXT DEFAULT '{"email":true,"sms":true,"push":true,"promo":false}',
                bloques_json TEXT DEFAULT '[]',
                accessibilite_json TEXT DEFAULT '{"texte_grand":false,"contraste_eleve":false,"reduire_animations":false}',
                FOREIGN KEY (user_id) REFERENCES utilisateurs(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS commandes_idempotentes (
                idempotency_key TEXT PRIMARY KEY,
                reponse_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        if conn.execute("SELECT COUNT(*) FROM produits").fetchone()[0] == 0:
            exemples = [
                ("TSH-01", "T-shirt coton", 12000, 5, "Hommes", ""),
                ("ROB-02", "Robe fluide", 22000, 4, "Femmes", ""),
                ("CHA-03", "Chaussures", 35000, 4, "Chaussures", ""),
                ("ENF-04", "Ensemble enfant", 15000, 6, "Enfants", ""),
                ("BIJ-05", "Collier doré", 9000, 8, "Bijoux et accessoires", ""),
                ("LIN-06", "Pyjama soie", 18000, 5, "Lingeries et vêtements de nuit", ""),
            ]
            conn.executemany("INSERT INTO produits VALUES (?, ?, ?, ?, ?, ?)", exemples)


app = FastAPI(title="DIGIFORT")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data: https:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'"
    )
    return response


(BASE_DIR / "static").mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
init_db()


def verifier_admin(authorization: str | None) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Accès réservé à l'entreprise.")
    token = authorization.split(" ", 1)[1].strip()
    now = time.time()
    exp = ADMIN_SESSIONS.get(token)
    if not exp or exp < now:
        ADMIN_SESSIONS.pop(token, None)
        raise HTTPException(status_code=401, detail="Session entreprise expirée ou invalide.")


def get_utilisateur_courant(authorization: str | None) -> sqlite3.Row:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Connexion requise.")
    token = authorization.split(" ", 1)[1].strip()
    th = hash_token(token)
    now = time.time()
    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM utilisateurs WHERE token_hash = ? AND token_expires_at > ?",
            (th, now),
        ).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Session invalide ou expirée.")
    return user


def _issue_user_token(conn: sqlite3.Connection, user_id: int) -> str:
    raw_token = secrets.token_urlsafe(32)
    expires_at = time.time() + SESSION_TTL_SECONDS
    conn.execute(
        "UPDATE utilisateurs SET token_hash = ?, token_expires_at = ? WHERE id = ?",
        (hash_token(raw_token), expires_at, user_id),
    )
    return raw_token


@app.post("/api/auth/register")
def register(request: Request, nom: str = Form(...), email: str = Form(...), password: str = Form(...)):
    ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"reg:{ip}", limit=10, window_sec=300)
    email_norm = email.strip().lower()
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Mot de passe : 8 caractères minimum.")
    pw_hash = hash_mot_de_passe(password)
    with get_db() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO utilisateurs (nom, email, password_hash) VALUES (?, ?, ?)",
                (nom.strip()[:80], email_norm[:120], pw_hash),
            )
            user_id = cur.lastrowid
            conn.execute("INSERT INTO parametres_utilisateur (user_id) VALUES (?)", (user_id,))
            token = _issue_user_token(conn, user_id)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Cet email est déjà utilisé.")
    return {"token": token, "nom": nom.strip()[:80], "email": email_norm}


@app.post("/api/auth/user-login")
def user_login(request: Request, email: str = Form(...), password: str = Form(...)):
    ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"ulogin:{ip}", limit=15, window_sec=300)
    email_norm = email.strip().lower()
    with get_db() as conn:
        user = conn.execute("SELECT * FROM utilisateurs WHERE email = ?", (email_norm,)).fetchone()
        if not user or not verifier_mot_de_passe(password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Identifiants incorrects.")
        token = _issue_user_token(conn, user["id"])
    return {"token": token, "nom": user["nom"], "email": user["email"]}


@app.post("/api/auth/user-logout")
def user_logout(authorization: str | None = Header(None)):
    user = get_utilisateur_courant(authorization)
    with get_db() as conn:
        conn.execute(
            "UPDATE utilisateurs SET token_hash = NULL, token_expires_at = 0 WHERE id = ?",
            (user["id"],),
        )
    return {"ok": True}


@app.get("/api/settings")
def get_settings(authorization: str | None = Header(None)):
    user = get_utilisateur_courant(authorization)
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM parametres_utilisateur WHERE user_id = ?", (user["id"],)
        ).fetchone()
    return {
        "utilisateur": {"nom": user["nom"], "email": user["email"]},
        "lieu_residence": row["lieu_residence"],
        "langue": row["langue"],
        "circulation": row["circulation"],
        "adresses": json.loads(row["adresses_json"]),
        "paiements": json.loads(row["paiements_json"]),
        "contacts_prefs": json.loads(row["contacts_prefs_json"]),
        "bloques": json.loads(row["bloques_json"]),
        "accessibilite": json.loads(row["accessibilite_json"]),
    }


def _sanitize_paiements(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    allowed = {"Mobile Money", "Carte bancaire", "Espèces à la livraison"}
    cleaned = []
    for item in raw[:20]:
        if isinstance(item, dict):
            ptype = str(item.get("type", "Mobile Money"))
            label = str(item.get("label", "")).strip()[:40]
            if ptype in allowed and label:
                cleaned.append({"type": ptype, "label": label})
    return cleaned


@app.put("/api/settings")
def update_settings(payload: dict, authorization: str | None = Header(None)):
    user = get_utilisateur_courant(authorization)
    langue = str(payload.get("langue", "fr"))
    if langue not in {"fr", "en", "ln"}:
        langue = "fr"
    circulation = str(payload.get("circulation", "moto"))
    if circulation not in {"moto", "voiture", "velo", "pied"}:
        circulation = "moto"
    adresses = [str(a).strip()[:160] for a in (payload.get("adresses") or [])[:20] if str(a).strip()]
    bloques = [str(b).strip().lower()[:120] for b in (payload.get("bloques") or [])[:100] if str(b).strip()]
    paiements = _sanitize_paiements(payload.get("paiements"))
    prefs_in = payload.get("contacts_prefs") or {}
    contacts_prefs = {
        "email": bool(prefs_in.get("email", True)),
        "sms": bool(prefs_in.get("sms", True)),
        "push": bool(prefs_in.get("push", True)),
        "promo": bool(prefs_in.get("promo", False)),
    }
    acc_in = payload.get("accessibilite") or {}
    accessibilite = {
        "texte_grand": bool(acc_in.get("texte_grand", False)),
        "contraste_eleve": bool(acc_in.get("contraste_eleve", False)),
        "reduire_animations": bool(acc_in.get("reduire_animations", False)),
    }
    with get_db() as conn:
        conn.execute(
            """
            UPDATE parametres_utilisateur
            SET lieu_residence = ?, langue = ?, circulation = ?,
                adresses_json = ?, paiements_json = ?, contacts_prefs_json = ?,
                bloques_json = ?, accessibilite_json = ?
            WHERE user_id = ?
            """,
            (
                str(payload.get("lieu_residence", "Pointe-Noire")).strip()[:100],
                langue,
                circulation,
                json.dumps(adresses, ensure_ascii=False),
                json.dumps(paiements, ensure_ascii=False),
                json.dumps(contacts_prefs, ensure_ascii=False),
                json.dumps(bloques, ensure_ascii=False),
                json.dumps(accessibilite, ensure_ascii=False),
                user["id"],
            ),
        )
    return {"ok": True}


@app.post("/api/messages")
def envoyer_message(destinataire_email: str = Form(...), texte: str = Form(...), authorization: str | None = Header(None)):
    sender = get_utilisateur_courant(authorization)
    dest_norm = destinataire_email.strip().lower()
    with get_db() as conn:
        dest = conn.execute("SELECT id FROM utilisateurs WHERE email = ?", (dest_norm,)).fetchone()
        if not dest:
            raise HTTPException(status_code=404, detail="Destinataire introuvable.")
        prefs = conn.execute(
            "SELECT bloques_json FROM parametres_utilisateur WHERE user_id = ?", (dest["id"],)
        ).fetchone()
        bloques = set(json.loads(prefs["bloques_json"])) if prefs else set()
        if sender["email"].lower() in bloques:
            raise HTTPException(status_code=403, detail="Vous êtes bloqué par ce contact.")
    return {"ok": True, "message": "Message accepté", "apercu": texte[:140]}


@app.post("/api/auth/login")
def admin_login(request: Request, password: str = Form(...)):
    ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"alogin:{ip}", limit=10, window_sec=300)
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Mot de passe entreprise incorrect.")
    token = secrets.token_urlsafe(32)
    ADMIN_SESSIONS[token] = time.time() + SESSION_TTL_SECONDS
    return {"token": token}


@app.post("/api/auth/logout")
def admin_logout(authorization: str | None = Header(None)):
    if authorization and authorization.startswith("Bearer "):
        ADMIN_SESSIONS.pop(authorization.split(" ", 1)[1].strip(), None)
    return {"ok": True}


@app.get("/api/categories")
def categories():
    return {"categories": ["Tous"] + CATEGORIES, "editable": CATEGORIES}


@app.get("/api/produits")
def lister_produits(categorie: str | None = None):
    with get_db() as conn:
        if categorie and categorie != "Tous":
            rows = conn.execute("SELECT * FROM produits WHERE categorie = ? ORDER BY sku", (categorie,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM produits ORDER BY sku").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/produits")
async def creer_produit(
    sku: str = Form(...),
    nom: str = Form(...),
    prix: int = Form(...),
    stock: int = Form(...),
    categorie: str = Form("Autres"),
    image: UploadFile | None = File(None),
    authorization: str | None = Header(None),
):
    verifier_admin(authorization)
    sku_clean = "".join(ch for ch in sku.strip().upper() if ch.isalnum() or ch in "-_")[:24]
    if not sku_clean:
        raise HTTPException(status_code=400, detail="SKU invalide.")
    if categorie not in CATEGORIES:
        categorie = "Autres"
    if prix <= 0 or stock < 0:
        raise HTTPException(status_code=400, detail="Prix ou stock invalide.")

    image_url = ""
    if image and image.filename:
        data = await image.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Image trop volumineuse (max 5 Mo).")
        detected = detect_image_type(data)
        if not detected:
            raise HTTPException(status_code=400, detail="Format image non autorisé (PNG, JPG, WEBP, GIF).")
        ext, _ = detected
        safe_name = f"{sku_clean}_{uuid.uuid4().hex[:10]}{ext}"
        dest = UPLOAD_DIR / safe_name
        dest.write_bytes(data)
        image_url = f"/static/uploads/{safe_name}"

    with get_db() as conn:
        try:
            conn.execute(
                "INSERT INTO produits VALUES (?, ?, ?, ?, ?, ?)",
                (sku_clean, nom.strip()[:120], prix, stock, categorie, image_url),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="SKU déjà existant.")
    return {"ok": True, "sku": sku_clean}


@app.post("/api/commandes")
def valider_commande(
    request: Request,
    payload: dict,
    idempotency_key: str | None = Header(None, alias="Idempotency-Key"),
):
    ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"cmd:{ip}", limit=30, window_sec=60)
    lignes = payload.get("lignes", [])
    if not isinstance(lignes, list) or not lignes:
        raise HTTPException(status_code=400, detail="Panier vide.")

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if idempotency_key:
            key = idempotency_key.strip()[:120]
            existing = conn.execute(
                "SELECT reponse_json FROM commandes_idempotentes WHERE idempotency_key = ?", (key,)
            ).fetchone()
            if existing:
                conn.commit()
                return JSONResponse(content=json.loads(existing["reponse_json"]))

        sous_total = Decimal("0")
        verifs: list[tuple[str, int]] = []
        for item in lignes:
            sku = str(item.get("sku", "")).strip().upper()
            qte = int(item.get("quantite", 0))
            if not sku or qte <= 0 or qte > 999:
                raise HTTPException(status_code=400, detail=f"Quantité invalide pour {sku}.")
            row = conn.execute("SELECT * FROM produits WHERE sku = ?", (sku,)).fetchone()
            if not row or qte > row["stock"]:
                raise HTTPException(status_code=400, detail=f"Stock insuffisant pour {sku}.")
            sous_total += Decimal(row["prix"]) * qte
            verifs.append((sku, qte))

        for sku, qte in verifs:
            cur = conn.execute(
                "UPDATE produits SET stock = stock - ? WHERE sku = ? AND stock >= ?",
                (qte, sku, qte),
            )
            if cur.rowcount != 1:
                raise HTTPException(status_code=409, detail=f"Conflit de stock sur {sku}.")

        remise = sous_total * Decimal("0.10") if sous_total >= Decimal("50000") else Decimal("0")
        base = sous_total - remise
        tva = base * Decimal("0.18")
        total = base + tva
        result = {
            "sous_total": arrondir_fcfa(sous_total),
            "remise": arrondir_fcfa(remise),
            "tva": arrondir_fcfa(tva),
            "total": arrondir_fcfa(total),
        }
        if idempotency_key:
            conn.execute(
                "INSERT OR IGNORE INTO commandes_idempotentes VALUES (?, ?, ?)",
                (idempotency_key.strip()[:120], json.dumps(result), time.time()),
            )
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@app.get("/", response_class=HTMLResponse)
def accueil():
    return """<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>DIGIFORT</title>
  <link rel="manifest" href="/static/manifest.json" />
  <style>
    :root { --bg:#f6f7f9; --card:#fff; --fg:#111; --font:15px; }
    body.large-text { --font:18px; }
    body.high-contrast { --bg:#000; --card:#141414; --fg:#fff; }
    body.reduce-motion * { transition:none !important; animation:none !important; }
    body { font-family: system-ui, sans-serif; font-size:var(--font); margin:0; background:var(--bg); color:var(--fg); }
    header { display:flex; justify-content:space-between; align-items:center; padding:12px 16px; background:#111; color:#fff; }
    .nav { display:flex; gap:8px; overflow-x:auto; padding:10px 16px; background:var(--card); border-bottom:1px solid #3333; }
    .nav button { padding:8px 12px; border:1px solid #8885; background:transparent; color:inherit; border-radius:8px; cursor:pointer; white-space:nowrap; }
    .nav button.active { background:#111; color:#fff; }
    .layout { display:grid; grid-template-columns: 2fr 1fr; gap:16px; padding:16px; }
    @media (max-width:800px){ .layout { grid-template-columns:1fr; } }
    .grid { display:grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap:12px; }
    .card, .box { background:var(--card); border-radius:10px; padding:12px; box-shadow:0 1px 4px rgba(0,0,0,.08); margin-bottom:12px; }
    .card img { width:100%; height:130px; object-fit:cover; border-radius:6px; background:#8883; }
    .row { display:flex; gap:8px; flex-wrap:wrap; margin:6px 0; }
    input, select, button { padding:7px 10px; border-radius:6px; border:1px solid #8886; background:var(--card); color:inherit; }
    .hidden { display:none; }
  </style>
</head>
<body>
  <header>
    <strong>DIGIFORT</strong>
    <div class="row">
      <button id="btnInstall" class="hidden">Installer</button>
      <button id="btnAdmin">Mode Entreprise</button>
    </div>
  </header>

  <div class="nav" id="mainTabs">
    <button class="active" data-view="shop">Boutique</button>
    <button data-view="settings">Paramètres</button>
  </div>
  <div class="nav" id="catTabs"></div>

  <div class="layout">
    <main id="viewShop">
      <div class="grid" id="grid"></div>
      <section id="adminPanel" class="box hidden">
        <h3>Gestion Entreprise</h3>
        <form id="formProd" class="row">
          <input name="sku" placeholder="SKU" required />
          <input name="nom" placeholder="Nom" required />
          <input name="prix" type="number" placeholder="Prix FCFA" required />
          <input name="stock" type="number" placeholder="Stock" required />
          <select name="categorie" id="adminCat"></select>
          <input name="image" type="file" accept="image/png,image/jpeg,image/webp,image/gif" />
          <button type="submit">Ajouter</button>
        </form>
      </section>
    </main>

    <main id="viewSettings" class="hidden">
      <div class="box" id="authBox">
        <h3>Connexion / Inscription</h3>
        <p id="userStatus">Non connecté</p>
        <div class="row">
          <input id="authNom" placeholder="Nom (inscription)" />
          <input id="authEmail" type="email" placeholder="Email" />
          <input id="authPass" type="password" placeholder="Mot de passe (8+ car.)" />
        </div>
        <div class="row">
          <button id="btnLogin">Se connecter</button>
          <button id="btnRegister">S'inscrire</button>
          <button id="btnLogout" class="hidden">Se déconnecter</button>
        </div>
      </div>

      <div class="box">
        <h3>Lieu de résidence, langue et circulation</h3>
        <div class="row">
          <input id="setResidence" placeholder="Lieu de résidence" />
          <select id="setLangue">
            <option value="fr">Français</option>
            <option value="en">English</option>
            <option value="ln">Lingala</option>
          </select>
          <select id="setCirculation">
            <option value="moto">Circulation : Moto</option>
            <option value="voiture">Circulation : Voiture</option>
            <option value="velo">Circulation : Vélo</option>
            <option value="pied">Circulation : À pied</option>
          </select>
        </div>
      </div>

      <div class="box">
        <h3>Mes adresses</h3>
        <div class="row">
          <input id="newAdresse" placeholder="Nouvelle adresse de livraison" />
          <button id="btnAddAdresse">Ajouter</button>
        </div>
        <ul id="listAdresses"></ul>
      </div>

      <div class="box">
        <h3>Mes options de paiement</h3>
        <div class="row">
          <select id="newPaiementType">
            <option value="Mobile Money">Mobile Money</option>
            <option value="Carte bancaire">Carte bancaire</option>
            <option value="Espèces à la livraison">Espèces à la livraison</option>
          </select>
          <input id="newPaiementLabel" placeholder="Libellé masqué (ex: MTN •••• 12)" />
          <button id="btnAddPaiement">Ajouter</button>
        </div>
        <ul id="listPaiements"></ul>
      </div>

      <div class="box">
        <h3>Préférences de contact</h3>
        <label><input type="checkbox" id="prefEmail" /> Email</label>
        <label><input type="checkbox" id="prefSms" /> SMS</label>
        <label><input type="checkbox" id="prefPush" /> Notifications push</label>
        <label><input type="checkbox" id="prefPromo" /> Offres promotionnelles</label>
      </div>

      <div class="box">
        <h3>Liste de contacts bloqués</h3>
        <div class="row">
          <input id="newBloque" placeholder="Email ou identifiant à bloquer" />
          <button id="btnAddBloque">Bloquer</button>
        </div>
        <ul id="listBloques"></ul>
      </div>

      <div class="box">
        <h3>Accessibilité</h3>
        <label><input type="checkbox" id="accTexte" /> Texte agrandi</label>
        <label><input type="checkbox" id="accContraste" /> Contraste élevé</label>
        <label><input type="checkbox" id="accAnim" /> Réduire les animations</label>
      </div>

      <div class="box row">
        <button id="btnSaveSettings">Enregistrer les paramètres</button>
        <button id="btnClearCache">Vider le cache</button>
      </div>
    </main>

    <aside class="box">
      <h3>Panier</h3>
      <ul id="cartList"></ul>
      <p id="cartTotal">Sous-total : 0 FCFA</p>
      <button id="btnCheckout">Valider la commande</button>
    </aside>
  </div>

  <script>
    function escapeHtml(str) {
      return String(str ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
    }

    let adminToken = sessionStorage.getItem("digifort_admin_token") || "";
    let userToken = sessionStorage.getItem("digifort_user_token") || "";
    let currentCat = "Tous";
    let produits = [];
    let panier = {};
    let deferredPrompt = null;
    let state = {
      lieu_residence: "Pointe-Noire", langue: "fr", circulation: "moto",
      adresses: [], paiements: [], bloques: [],
      contacts_prefs: { email: true, sms: true, push: true, promo: false },
      accessibilite: { texte_grand: false, contraste_eleve: false, reduire_animations: false }
    };

    window.addEventListener("beforeinstallprompt", (e) => {
      e.preventDefault(); deferredPrompt = e;
      document.getElementById("btnInstall").classList.remove("hidden");
    });
    document.getElementById("btnInstall").onclick = async () => {
      if (!deferredPrompt) return; deferredPrompt.prompt(); deferredPrompt = null;
    };
    if ("serviceWorker" in navigator) navigator.serviceWorker.register("/static/sw.js").catch(() => {});

    document.querySelectorAll("#mainTabs button").forEach(btn => {
      btn.onclick = () => {
        document.querySelectorAll("#mainTabs button").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        const isSettings = btn.dataset.view === "settings";
        document.getElementById("viewShop").classList.toggle("hidden", isSettings);
        document.getElementById("viewSettings").classList.toggle("hidden", !isSettings);
        document.getElementById("catTabs").classList.toggle("hidden", isSettings);
      };
    });

    function applyAccessibility() {
      document.body.classList.toggle("large-text", !!state.accessibilite.texte_grand);
      document.body.classList.toggle("high-contrast", !!state.accessibilite.contraste_eleve);
      document.body.classList.toggle("reduce-motion", !!state.accessibilite.reduire_animations);
    }

    function renderList(containerId, items, formatter) {
      const ul = document.getElementById(containerId);
      ul.innerHTML = "";
      items.forEach((item, idx) => {
        const li = document.createElement("li");
        li.textContent = formatter(item) + " ";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = "x";
        btn.onclick = () => {
          if (containerId === "listAdresses") state.adresses.splice(idx, 1);
          if (containerId === "listPaiements") state.paiements.splice(idx, 1);
          if (containerId === "listBloques") state.bloques.splice(idx, 1);
          renderSettings();
        };
        li.appendChild(btn);
        ul.appendChild(li);
      });
    }

    function renderSettings() {
      document.getElementById("setResidence").value = state.lieu_residence || "";
      document.getElementById("setLangue").value = state.langue || "fr";
      document.getElementById("setCirculation").value = state.circulation || "moto";
      document.getElementById("prefEmail").checked = !!state.contacts_prefs.email;
      document.getElementById("prefSms").checked = !!state.contacts_prefs.sms;
      document.getElementById("prefPush").checked = !!state.contacts_prefs.push;
      document.getElementById("prefPromo").checked = !!state.contacts_prefs.promo;
      document.getElementById("accTexte").checked = !!state.accessibilite.texte_grand;
      document.getElementById("accContraste").checked = !!state.accessibilite.contraste_eleve;
      document.getElementById("accAnim").checked = !!state.accessibilite.reduire_animations;

      renderList("listAdresses", state.adresses, a => a);
      renderList("listPaiements", state.paiements, p => `${p.type} — ${p.label}`);
      renderList("listBloques", state.bloques, b => b);
      applyAccessibility();
    }

    document.getElementById("btnAddAdresse").onclick = () => {
      const v = document.getElementById("newAdresse").value.trim();
      if (!v) return; state.adresses.push(v); document.getElementById("newAdresse").value = ""; renderSettings();
    };
    document.getElementById("btnAddPaiement").onclick = () => {
      const type = document.getElementById("newPaiementType").value;
      const label = document.getElementById("newPaiementLabel").value.trim();
      if (!label) return; state.paiements.push({ type, label }); document.getElementById("newPaiementLabel").value = ""; renderSettings();
    };
    document.getElementById("btnAddBloque").onclick = () => {
      const v = document.getElementById("newBloque").value.trim().toLowerCase();
      if (!v) return; state.bloques.push(v); document.getElementById("newBloque").value = ""; renderSettings();
    };

    ["accTexte", "accContraste", "accAnim"].forEach(id => {
      document.getElementById(id).onchange = () => {
        state.accessibilite = {
          texte_grand: document.getElementById("accTexte").checked,
          contraste_eleve: document.getElementById("accContraste").checked,
          reduire_animations: document.getElementById("accAnim").checked,
        };
        applyAccessibility();
      };
    });

    async function loadUserSettings() {
      document.getElementById("btnLogout").classList.toggle("hidden", !userToken);
      if (!userToken) {
        document.getElementById("userStatus").textContent = "Non connecté (paramètres locaux actifs)";
        const local = localStorage.getItem("digifort_settings_local");
        if (local) state = { ...state, ...JSON.parse(local) };
        renderSettings();
        return;
      }
      const r = await fetch("/api/settings", { headers: { Authorization: `Bearer ${userToken}` } });
      if (!r.ok) { userToken = ""; sessionStorage.removeItem("digifort_user_token"); return loadUserSettings(); }
      const d = await r.json();
      document.getElementById("userStatus").textContent = `Connecté : ${d.utilisateur.nom} (${d.utilisateur.email})`;
      state = { ...state, ...d };
      renderSettings();
    }

    async function authRequest(url, payload) {
      const fd = new FormData();
      Object.entries(payload).forEach(([k, v]) => fd.append(k, v));
      const r = await fetch(url, { method: "POST", body: fd });
      const d = await r.json();
      if (!r.ok) return alert(d.detail || "Erreur d'authentification");
      userToken = d.token;
      sessionStorage.setItem("digifort_user_token", userToken);
      await loadUserSettings();
    }

    document.getElementById("btnLogin").onclick = () => authRequest("/api/auth/user-login", {
      email: document.getElementById("authEmail").value,
      password: document.getElementById("authPass").value,
    });
    document.getElementById("btnRegister").onclick = () => authRequest("/api/auth/register", {
      nom: document.getElementById("authNom").value || "Client",
      email: document.getElementById("authEmail").value,
      password: document.getElementById("authPass").value,
    });
    document.getElementById("btnLogout").onclick = async () => {
      if (userToken) {
        await fetch("/api/auth/user-logout", { method: "POST", headers: { Authorization: `Bearer ${userToken}` } }).catch(() => {});
      }
      userToken = ""; sessionStorage.removeItem("digifort_user_token"); loadUserSettings();
    };

    document.getElementById("btnSaveSettings").onclick = async () => {
      state.lieu_residence = document.getElementById("setResidence").value;
      state.langue = document.getElementById("setLangue").value;
      state.circulation = document.getElementById("setCirculation").value;
      state.contacts_prefs = {
        email: document.getElementById("prefEmail").checked,
        sms: document.getElementById("prefSms").checked,
        push: document.getElementById("prefPush").checked,
        promo: document.getElementById("prefPromo").checked,
      };
      localStorage.setItem("digifort_settings_local", JSON.stringify(state));
      if (userToken) {
        const r = await fetch("/api/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${userToken}` },
          body: JSON.stringify(state),
        });
        if (!r.ok) return alert("Erreur sauvegarde serveur");
      }
      alert("Paramètres enregistrés.");
    };

    document.getElementById("btnClearCache").onclick = async () => {
      if ("caches" in window) {
        const keys = await caches.keys();
        await Promise.all(keys.map(k => caches.delete(k)));
      }
      localStorage.removeItem("digifort_settings_local");
      sessionStorage.clear();
      alert("Cache vidé.");
    };

    document.getElementById("btnAdmin").onclick = async () => {
      if (adminToken) {
        await fetch("/api/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${adminToken}` } }).catch(() => {});
        adminToken = ""; sessionStorage.removeItem("digifort_admin_token"); updateAdminUI(); return;
      }
      const pwd = prompt("Mot de passe entreprise :"); if (!pwd) return;
      const fd = new FormData(); fd.append("password", pwd);
      const r = await fetch("/api/auth/login", { method: "POST", body: fd });
      if (!r.ok) return alert("Mot de passe incorrect");
      adminToken = (await r.json()).token;
      sessionStorage.setItem("digifort_admin_token", adminToken);
      updateAdminUI();
    };
    function updateAdminUI() {
      document.getElementById("adminPanel").classList.toggle("hidden", !adminToken);
      document.getElementById("btnAdmin").textContent = adminToken ? "Quitter Entreprise" : "Mode Entreprise";
    }

    async function init() {
      const d = await (await fetch("/api/categories")).json();
      const adminCat = document.getElementById("adminCat");
      adminCat.innerHTML = "";
      d.editable.forEach(c => { const opt = document.createElement("option"); opt.value = c; opt.textContent = c; adminCat.appendChild(opt); });

      const catTabs = document.getElementById("catTabs");
      catTabs.innerHTML = "";
      d.categories.forEach(c => {
        const b = document.createElement("button");
        b.textContent = c;
        if (c === currentCat) b.classList.add("active");
        b.onclick = () => selectCat(c);
        catTabs.appendChild(b);
      });
      updateAdminUI();
      await loadProduits();
      await loadUserSettings();
    }

    async function selectCat(cat) {
      currentCat = cat;
      document.querySelectorAll("#catTabs button").forEach(b => b.classList.toggle("active", b.textContent === cat));
      await loadProduits();
    }

    async function loadProduits() {
      produits = await (await fetch(`/api/produits?categorie=${encodeURIComponent(currentCat)}`)).json();
      const grid = document.getElementById("grid");
      grid.innerHTML = "";
      produits.forEach(p => {
        const card = document.createElement("div");
        card.className = "card";
        const img = document.createElement("img");
        img.src = p.image_url || "/static/placeholder.png";
        img.alt = p.nom;
        const h4 = document.createElement("h4");
        h4.textContent = p.nom;
        const small = document.createElement("small");
        small.textContent = `${p.categorie} • Stock: ${p.stock}`;
        const price = document.createElement("p");
        const strong = document.createElement("strong");
        strong.textContent = `${p.prix} FCFA`;
        price.appendChild(strong);
        const btn = document.createElement("button");
        btn.textContent = "Ajouter";
        btn.disabled = p.stock <= 0;
        btn.onclick = () => addCart(p.sku);
        card.append(img, h4, small, price, btn);
        grid.appendChild(card);
      });
    }

    function addCart(sku) {
      const p = produits.find(x => x.sku === sku); if (!p) return;
      const next = (panier[sku]?.quantite || 0) + 1;
      if (next > p.stock) return alert("Stock max atteint");
      panier[sku] = { sku, nom: p.nom, prix: p.prix, quantite: next };
      renderCart();
    }

    function renderCart() {
      const items = Object.values(panier);
      const ul = document.getElementById("cartList");
      ul.innerHTML = "";
      items.forEach(i => {
        const li = document.createElement("li");
        li.textContent = `${i.nom} x${i.quantite}`;
        ul.appendChild(li);
      });
      const sub = items.reduce((s, i) => s + i.prix * i.quantite, 0);
      document.getElementById("cartTotal").textContent = `Sous-total : ${sub} FCFA`;
    }

    document.getElementById("formProd").onsubmit = async (e) => {
      e.preventDefault();
      const r = await fetch("/api/produits", {
        method: "POST", headers: { Authorization: `Bearer ${adminToken}` }, body: new FormData(e.target)
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) return alert(d.detail || "Erreur création produit");
      e.target.reset(); await loadProduits();
    };

    document.getElementById("btnCheckout").onclick = async () => {
      const lignes = Object.values(panier).map(i => ({ sku: i.sku, quantite: i.quantite }));
      const idem = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
      const r = await fetch("/api/commandes", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": idem },
        body: JSON.stringify({ lignes })
      });
      const data = await r.json();
      if (!r.ok) return alert(data.detail || "Erreur commande");
      alert(`Commande validée ! Total : ${data.total} FCFA`);
      panier = {}; renderCart(); await loadProduits();
    };

    init();
  </script>
</body>
</html>"""


@app.get("/manifest.json", include_in_schema=False)
def manifest_alias():
    return FileResponse(BASE_DIR / "static" / "manifest.json")