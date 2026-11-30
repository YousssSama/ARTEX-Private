# ARTEX — guide agent (racine)

Plateforme autonome de test de sécurité (bug bounty). Backend **Go**, frontend **Next.js 16 / React 19**,
persistance **PostgreSQL**. Ce fichier est chargé à chaque session : il reste **court et pointe vers les docs**.
Ne pas y recopier le contenu des docs — les lire à la demande.

## Carte du dépôt

| Zone | Rôle | Doc approfondie |
| --- | --- | --- |
| `cmd/artex` | Point d'entrée du process | — |
| `config` | Résolution config fichier + env (env gagne) | — |
| `db` | Toute la persistance, `schema.sql` + migrations | `docs/ARCHITECTURE.md` §1 |
| `agent` | Rôles LLM (`goals`, `planner`, `worker`, `mainagent`, `retester`) + outils | `docs/ARCHITECTURE.md` §3 |
| `server` | API HTTP (~270 routes), `Manager`, `Engine`, JWT, SSE | `docs/ARCHITECTURE.md` §4 |
| `traffic` | Proxy MITM d'enregistrement, replay, archive | `docs/traffic-*.md` |
| `intercept` / `guard` | Portail d'approbation (hook `PreToolUse`) + câblage | `docs/ARCHITECTURE.md` §5 |
| `egress` / `egress-guard` | Gouverneur de bruit réseau (token bucket, backoff) | — |
| `llmpool` / `llmrec` | Pool de providers + capture fil brut | — |
| `report` | Rendu des livrables (Markdown, CSV, JSON) | — |
| `skills/` | Un `SKILL.md` par sous-dossier (méthodo de hunt) | — |
| `web/` | Frontend, embarqué via `-tags embedui` | `web/CLAUDE.md` |

**Architecture complète :** `docs/ARCHITECTURE.md` (carte code, flux bout-en-bout, frontières de confiance, ADR).
**Exploitation / démarrage / config :** `docs/OPS.md`.
Chaque sous-dossier avec un `CLAUDE.md` (`agent/`, `server/`, `db/`, `web/`) charge ses détails **à la demande**.

## Build, lancer, vérifier

- **Dev** (backend `:8787` + proxy `:8788` + front `:5173`) : `./dev.sh`
- **Vérif locale (= CI)** : `scripts/verify.sh` — rapide par défaut ; `--full` ajoute `go test -race` + build web statique.
- **Go seul** : `go build ./... && go vet ./... && go test ./...` ; toujours `gofmt`.
- **Web** : dans `web/`, `npm run check` (Biome lint+format), `npm run build`. Tests : `npm run test:*`.

## Règles du projet (voir `CONTRIBUTING.md`)

- **Une migration publiée ne se modifie jamais** — corriger en avant avec une nouvelle (`db/migrations/NNNN_*.sql`).
- **Support provider générique** : tout endpoint compatible OpenAI/Anthropic passe par un *model profile*.
  Pas de logo, code promo, endpoint ni variable d'env spécifiques à un fournisseur.
- **PR focalisée**, une préoccupation par PR ; max 7 PR ouvertes par contributeur.
- **Secrets** : jamais en clair sur disque/log ; colonnes scellées AES-256-GCM (`db/secrets.go`).

## Convention « contexte »

Ce dépôt est gros : garder ce fichier concis. Toute connaissance durable va dans `docs/` (versionné)
ou dans un `CLAUDE.md` de sous-dossier (chargé à la demande), pas inline ici.
