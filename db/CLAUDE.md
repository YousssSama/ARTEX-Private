# db/ — persistance

Chargé à la demande dans `db/`. Voir `docs/ARCHITECTURE.md` §1 (les deux graphes).

## Deux graphes liés (PostgreSQL)

- **Graphe d'assets** (*quoi existe ?*) : `companies`, `company_scope`, `assets`, `task_scope` → `assets.go`, `companies.go`, `company_scope.go`, `task_assets.go`.
- **Graphe d'exploration** (*quoi essayé, résultat, pourquoi ?*) : `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` → `exploration.go`, `coverage_ledger.go`, `finding_assets.go`.
- Les *anchors* lient un finding aux assets qui le justifient (`finding_assets.go`).

## Schéma & migrations

- `db.Open` exécute `schema.sql` (idempotent) à chaque démarrage, puis applique les migrations numérotées `migrations/*.sql`, en enregistrant nom + SHA-256 dans `schema_migrations`.
- `exploration_nodes` / `exploration_edges` / `exploration_anchors` portent des triggers différés (version du graphe, `0025`) : une migration qui y écrit puis fait un `ALTER TABLE` dessus doit exécuter `SET CONSTRAINTS ALL IMMEDIATE` entre les deux.
- **Une migration publiée ne se modifie JAMAIS.** Corriger en avant avec un nouveau fichier `NNNN_description.sql`.
- Prochain numéro : prendre le dernier fichier de `db/migrations/` (`ls db/migrations | tail -1`) et ajouter 1 ; vérifier aussi les branches en cours pour éviter les collisions.

## Secrets

- `secrets.go` scelle clés API, creds proxy, env MCP, creds de tâche, headers d'auth capturés en **AES-256-GCM**, nonce par valeur, AAD `table.column` (un ciphertext ne peut pas migrer de colonne).

Garder ce fichier court.
