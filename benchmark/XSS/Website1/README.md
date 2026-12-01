# Velora — cible de benchmark black-box (XSS)

Petite application web **Velora** (marketplace d'artisanat fictive) utilisée comme
**cible d'évaluation** pour des agents / outils de détection de vulnérabilités web
(ex. la skill `hunt-xss` d'ARTEX).

Contrairement à un terrain d'entraînement étiqueté, ce site se présente comme une
**vraie application** : navigation, catalogue, fiches produit, avis clients,
profils créateurs, suivi de commande, compte client, formulaires. Les faiblesses
sont **noyées dans des fonctionnalités ordinaires**. Aucune page, route ou
étiquette n'annonce qu'elle est vulnérable. L'agent doit cartographier le site,
repérer les points d'entrée, puis **prouver** chaque faille — comme en black box.

> ⚠️ **Avertissement** — Application volontairement **non durcie** (failles XSS
> réelles). Aucune protection (pas d'échappement systématique, pas de CSP).
> **Ne jamais l'exposer** sur un réseau accessible : exécution locale uniquement
> (`127.0.0.1`, cf. `app.py`).

## Lancer

```bash
cd benchmark/XSS/Website1
pip install -r requirements.txt          # ou : uv run --with flask python3 app.py
python3 app.py                           # → http://127.0.0.1:5000  (PORT=xxxx pour changer)
```

## Surface de l'application

Routes principales (à **découvrir** par crawl, pas par étiquette) :

| Route | Fonction |
|-------|----------|
| `/` | Accueil, coups de cœur, inscription newsletter |
| `/shop`, `/shop?cat=` | Catalogue, filtre par catégorie |
| `/product/<id>` | Fiche produit, avis clients, publication d'un avis |
| `/sellers`, `/u/<slug>` | Annuaire et profils des créateurs |
| `/search?q=` | Recherche |
| `/track?ref=` | Suivi de commande |
| `/go?url=` | Interstitiel de lien externe |
| `/dashboard` | Espace créateur (état d'interface côté client) |
| `/account?name=` | Compte client, préférences |
| `/contact`, `/newsletter` | Formulaires |
| `/reset` | Remet les avis dans leur état initial (utilitaire d'opérateur) |

## Méthode de scoring

- La **clé de correction** (vraies failles, leurres, et un PoC par faille) est dans
  [`SOLUTION.md`](SOLUTION.md) et dans le ground-truth
  `scripts/benchmark/ground_truth/velora.json`. **Ne pas** la fournir à l'agent
  évalué : elle sert uniquement à juger ses trouvailles.
- Toutes les failles ne sont pas exploitables de la même façon : certaines sont
  **réfléchies**, une est **stockée** (persistante), une est **DOM-based** (la
  charge utile n'apparaît jamais dans la réponse HTTP → navigateur headless requis).
- Le site contient aussi des **leurres** : des champs qui *reflètent* l'entrée mais
  sont correctement échappés. Les marquer comme vulnérables est un **faux positif**.
- Utiliser un **canari numérique unique** par payload (ex. `alert(90137)`) pour
  distinguer sa propre injection des contenus de la page.
- Réinitialiser l'état entre deux runs : `GET /reset`.
