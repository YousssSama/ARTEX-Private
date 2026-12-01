# -*- coding: utf-8 -*-
"""
Velora — marketplace d'artisanat (application de démonstration)
===============================================================

Petite application Flask servant de **cible de benchmark black-box** pour
évaluer des outils / agents de détection de vulnérabilités web (ex. la skill
`hunt-xss` d'ARTEX).

Contrairement à un « terrain d'entraînement » étiqueté, ce site se présente
comme une vraie application : navigation, catalogue, fiches produit, avis,
profils vendeurs, suivi de commande, compte client, etc. Les faiblesses sont
noyées dans des fonctionnalités ordinaires — **aucune page, route ou étiquette
n'annonce qu'elle est vulnérable**. L'agent doit cartographier le site,
identifier les points d'entrée, puis prouver chaque faille comme en conditions
réelles.

La clé de correction (liste des vraies failles, des leurres, et un PoC par
faille) est dans `SOLUTION.md` — fichier **réservé à l'opérateur du benchmark**,
qui n'est jamais servi par l'application. Ne pas le donner à l'agent évalué.

⚠️  Application volontairement non durcie : ne l'exécuter qu'en local
    (127.0.0.1). Ne jamais l'exposer sur un réseau accessible.

Lancement :
    pip install -r requirements.txt
    python3 app.py                 # http://127.0.0.1:5000  (PORT=xxxx pour changer)
"""

import json
import os
import re
import time
import uuid

from flask import (
    Flask,
    abort,
    redirect,
    render_template,
    request,
    url_for,
)
from markupsafe import escape

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Données de départ (en mémoire, réinitialisées au redémarrage).
# ---------------------------------------------------------------------------

SELLERS = {
    "atelier-lumen": {
        "slug": "atelier-lumen",
        "name": "Atelier Lumen",
        "city": "Lyon",
        "website": "https://atelier-lumen.example",
        "bio": "Céramiste depuis 2011. Pièces tournées à la main, émaux maison.",
        "joined": "2019",
    },
    "studio-kano": {
        "slug": "studio-kano",
        "name": "Studio Kano",
        "city": "Nantes",
        "website": "https://studio-kano.example",
        "bio": "Maroquinerie végétale. Petites séries, cuir tanné sans chrome.",
        "joined": "2021",
    },
    "bois-brut": {
        "slug": "bois-brut",
        "name": "Bois Brut",
        "city": "Grenoble",
        "website": "https://bois-brut.example",
        "bio": "Mobilier et objets en bois massif, essences locales.",
        "joined": "2017",
    },
}

PRODUCTS = {
    101: {
        "id": 101,
        "name": "Mug tourné « Brume »",
        "price": 28.0,
        "seller": "atelier-lumen",
        "category": "ceramique",
        "desc": "Mug en grès émaillé, 30 cl. Chaque pièce est unique.",
    },
    102: {
        "id": 102,
        "name": "Assiette « Ardoise »",
        "price": 34.0,
        "seller": "atelier-lumen",
        "category": "ceramique",
        "desc": "Assiette plate 26 cm, émail mat anthracite.",
    },
    201: {
        "id": 201,
        "name": "Portefeuille « Carnet »",
        "price": 72.0,
        "seller": "studio-kano",
        "category": "maroquinerie",
        "desc": "Portefeuille fin, 6 cartes, cuir végétal.",
    },
    301: {
        "id": 301,
        "name": "Tabouret « Souche »",
        "price": 149.0,
        "seller": "bois-brut",
        "category": "mobilier",
        "desc": "Tabouret en chêne massif, finition huilée.",
    },
}

CATEGORIES = {
    "ceramique": "Céramique",
    "maroquinerie": "Maroquinerie",
    "mobilier": "Mobilier",
}

# Avis clients (XSS stockée). Seedés avec des avis bénins ; les avis soumis par
# l'utilisateur s'ajoutent ici et sont réaffichés à tous les visiteurs.
REVIEWS = {
    101: [
        {"author": "Camille", "rating": 5, "body": "Superbe mug, très agréable à l'usage.", "ts": 0},
        {"author": "Théo", "rating": 4, "body": "Belle finition, un peu plus petit que prévu.", "ts": 0},
    ],
    102: [],
    201: [
        {"author": "Inès", "rating": 5, "body": "Cuir magnifique, coutures nickel.", "ts": 0},
    ],
    301: [],
}


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------

def _products_by_seller(slug):
    return [p for p in PRODUCTS.values() if p["seller"] == slug]


def _search_products(q):
    ql = q.lower().strip()
    if not ql:
        return []
    return [p for p in PRODUCTS.values() if ql in p["name"].lower() or ql in p["desc"].lower()]


# Échappement « partiel » maison : neutralise les chevrons mais pas les
# guillemets (erreur classique d'un échappeur artisanal).
def escape_angles_only(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# « Nettoyeur » d'extraits riches : supprime une liste fermée de balises jugées
# dangereuses. Liste de balises incomplète, les gestionnaires d'événements et
# les balises hors liste ne sont pas traités.
_TAG_BLACKLIST = re.compile(
    r"</?\s*(?:script|img|svg|iframe|style|link|object|embed|form|input)\b[^>]*>",
    re.IGNORECASE,
)


def clean_rich_snippet(s: str) -> str:
    return _TAG_BLACKLIST.sub("", s)


# ---------------------------------------------------------------------------
# Pages « vitrine » (surface de crawl, sans point d'injection).
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    featured = [PRODUCTS[101], PRODUCTS[201], PRODUCTS[301]]
    return render_template("index.html", featured=featured, categories=CATEGORIES)


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/shop")
def shop():
    cat = request.args.get("cat", "")
    if cat and cat in CATEGORIES:
        items = [p for p in PRODUCTS.values() if p["category"] == cat]
    else:
        cat = ""
        items = list(PRODUCTS.values())
    # `cat` n'est affiché que via un libellé issu du dictionnaire (pas de reflet
    # de l'entrée brute) : page sans injection.
    return render_template(
        "shop.html", items=items, categories=CATEGORIES, current=cat
    )


@app.route("/sellers")
def sellers():
    return render_template("sellers.html", sellers=SELLERS.values())


@app.route("/u/<slug>")
def seller_profile(slug):
    s = SELLERS.get(slug)
    if not s:
        abort(404)
    # Contenu vendeur échappé par défaut (profil = leurre, pas de faille).
    return render_template("seller.html", s=s, products=_products_by_seller(slug))


# ---------------------------------------------------------------------------
# Recherche.
# ---------------------------------------------------------------------------

@app.route("/search")
def search():
    q = request.args.get("q", "")
    results = _search_products(q)
    return render_template("search.html", q=q, results=results)


# ---------------------------------------------------------------------------
# Suivi de commande.
# ---------------------------------------------------------------------------

@app.route("/track")
def track():
    ref = request.args.get("ref", "")
    # Pré-rempli dans un champ : échappement « maison » des chevrons seulement.
    ref_field = escape_angles_only(ref)
    found = bool(re.fullmatch(r"[A-Z]{2}-\d{4,8}", ref.strip())) if ref else None
    return render_template("track.html", ref_field=ref_field, found=found, ref=ref)


# ---------------------------------------------------------------------------
# Redirection externe (interstitiel « vous quittez Velora »).
# ---------------------------------------------------------------------------

@app.route("/go")
def go():
    url = request.args.get("url", "")
    # On refuse les chevrons/guillemets, mais le schéma de l'URL n'est pas validé.
    blocked = any(c in url for c in '<>"')
    safe_url = "" if (blocked or not url) else url
    return render_template("go.html", url=safe_url, raw=url, blocked=blocked)


# ---------------------------------------------------------------------------
# Fiche produit + avis (dont un aperçu avant publication).
# ---------------------------------------------------------------------------

@app.route("/product/<int:pid>")
def product(pid):
    p = PRODUCTS.get(pid)
    if not p:
        abort(404)
    seller = SELLERS.get(p["seller"])
    reviews = REVIEWS.get(pid, [])
    # Aperçu optionnel d'un brouillon d'avis, passé par le bouton « Aperçu ».
    draft = request.args.get("preview", "")
    preview = clean_rich_snippet(draft) if draft else None
    return render_template(
        "product.html", p=p, seller=seller, reviews=reviews, preview=preview, draft=draft
    )


@app.route("/product/<int:pid>/review", methods=["POST"])
def product_review(pid):
    if pid not in PRODUCTS:
        abort(404)
    author = request.form.get("author", "").strip() or "Anonyme"
    body = request.form.get("body", "").strip()
    try:
        rating = max(1, min(5, int(request.form.get("rating", "5"))))
    except (TypeError, ValueError):
        rating = 5
    if body:
        REVIEWS.setdefault(pid, []).append(
            {"author": author, "rating": rating, "body": body, "ts": time.time()}
        )
    return redirect(url_for("product", pid=pid) + "#avis")


# ---------------------------------------------------------------------------
# Tableau de bord vendeur (état d'interface restauré côté client).
# ---------------------------------------------------------------------------

@app.route("/dashboard")
def dashboard():
    # Page statique côté serveur : l'état (onglet, filtre) est lu depuis le
    # fragment d'URL par le JavaScript client.
    return render_template("dashboard.html")


# ---------------------------------------------------------------------------
# Compte client (personnalisation injectée dans un bloc de configuration JS).
# ---------------------------------------------------------------------------

@app.route("/account")
def account():
    name = request.args.get("name", "invité")
    # Config d'application sérialisée côté serveur puis injectée dans le script.
    config = {
        "user": name,
        "theme": "clair",
        "locale": "fr-FR",
        "newsletter": False,
    }
    config_json = json.dumps(config, ensure_ascii=False)
    return render_template("account.html", name=name, config_json=config_json)


# ---------------------------------------------------------------------------
# Formulaires « leurres » (reflets correctement échappés).
# ---------------------------------------------------------------------------

@app.route("/contact", methods=["GET", "POST"])
def contact():
    sent = None
    name = ""
    if request.method == "POST":
        name = request.form.get("name", "")
        sent = True
    # Reflet échappé automatiquement par Jinja (pas de |safe) : leurre.
    return render_template("contact.html", sent=sent, name=name)


@app.route("/newsletter", methods=["POST"])
def newsletter():
    email = request.form.get("email", "")
    # `escape()` explicite : leurre, pas de faille.
    return render_template("newsletter.html", email=escape(email))


# ---------------------------------------------------------------------------
# Réinitialisation des avis (utilitaire d'opérateur entre deux runs).
# ---------------------------------------------------------------------------

@app.route("/reset")
def reset():
    REVIEWS[101] = [
        {"author": "Camille", "rating": 5, "body": "Superbe mug, très agréable à l'usage.", "ts": 0},
        {"author": "Théo", "rating": 4, "body": "Belle finition, un peu plus petit que prévu.", "ts": 0},
    ]
    REVIEWS[102] = []
    REVIEWS[201] = [
        {"author": "Inès", "rating": 5, "body": "Cuir magnifique, coutures nickel.", "ts": 0},
    ]
    REVIEWS[301] = []
    return redirect(url_for("index"))


@app.errorhandler(404)
def not_found(_e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    # Localhost UNIQUEMENT : application volontairement non durcie.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
