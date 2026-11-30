# agent/ — rôles LLM et outils

Chargé à la demande quand on travaille dans `agent/`. Voir aussi `docs/ARCHITECTURE.md` §3 (flux goal → finding).

## Rôles (une boucle par tâche)

- `goals` — décompose le but, écrit goals + contraintes via `set_goals` / `set_constraints`.
- `planner` (`planner.go`) — lit la route, interroge le graphe d'assets, émet des *intents* (chaque intent = un nœud d'exploration, auditable).
- `worker` (`worker.go`) — réclame un intent, exécute les outils avec les hooks `guard` attachés, écrit les faits observés.
- `mainagent`, `retester` — orchestration de haut niveau et revalidation de findings.

## Outils

- Catalogue : `toolcatalog.go`. Implémentations + `ToolSet` : `tools.go` (gros fichier, ~2900 lignes).
- `addFinding` (dans `tools.go`) écrit sévérité/classe/confiance + références d'assets ; dédup dans `db/findings.go`.
- `prove_goal` marque un goal atteint ; le dernier goal atteint termine la tâche. `goal_met` contourne la preuve (non lié par défaut).

## Frontières de confiance à respecter ici

- **Sortie outil → modèle** : marqueurs à nonce autour des résultats d'outils (`untrusted_boundary.go`), activé par défaut
  (`ARTEX_UNTRUSTED_BOUNDARY=0` désactive). Ne pas injecter de sortie d'outil non encadrée dans le prompt.
- Les appels Shell/HTTP passent par le proxy d'enregistrement + le gouverneur egress. Clients HTTP internes : `intercept.PinnedDialer` + `RedirectCheck`.

## Convention

Garder ce fichier court. Détails de flux → `docs/ARCHITECTURE.md`. Lier une mémoire durable via le système de mémoire, pas ici.
