# db/ — persistance

Chargé à la demande dans `db/`. Voir `docs/ARCHITECTURE.md` §1 (les deux graphes).

## Deux graphes liés (PostgreSQL)

- **Graphe d'assets** (*quoi existe ?*) : `companies`, `company_scope`, `assets`, `task_scope` → `assets.go`, `companies.go`, `company_scope.go`, `task_assets.go`.
- **Graphe d'exploration** (*quoi essayé, résultat, pourquoi ?*) : `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` → `exploration.go`, `coverage_ledger.go`, `finding_assets.go`.
- Les *anchors* lient un finding aux assets qui le justifient (`finding_assets.go`).

## Schéma & migrations

- `db.Open` exécute `schema.sql` (idempotent) à chaque démarrage, puis applique les migrations numérotées `migrations/*.sql`, en enregistrant nom + SHA-256 dans `schema_migrations`.
- **Une migration publiée ne se modifie JAMAIS.** Corriger en avant avec un nouveau fichier `NNNN_description.sql`.
- Prochain numéro : regarder le dernier `migrations/` (actuellement jusqu'à `0017_*`).

## Secrets

- `secrets.go` scelle clés API, creds proxy, env MCP, creds de tâche, headers d'auth capturés en **AES-256-GCM**, nonce par valeur, AAD `table.column` (un ciphertext ne peut pas migrer de colonne).

Garder ce fichier court.
