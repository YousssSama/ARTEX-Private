# server/ — API HTTP + orchestration

Chargé à la demande dans `server/`. Voir `docs/ARCHITECTURE.md` §4 (contrôle d'exécution).

## Repères

- `server.go` (~4800 lignes) — mux `net/http`, ~270 routes. Chercher les handlers par nom (`createTask`, etc.) plutôt que lire tout le fichier.
- `manager.go` / `engine.go` / `orchestration.go` — `Manager` (état des tâches), `Engine.Run` (boucle planner + N workers sous contexte de tâche).
- Auth JWT ; diffusion SSE ; clés JWT dans `KeyDir()`, jamais dans le data dir navigable.

## Contrôle d'exécution

- Pause/cancel/kill attachent une cause nommée via `context.WithCancelCause` (la trace enregistre qui a stoppé).
- `steerBox` met en file une correction de cap que le hook `PreToolUse` du worker draine avant le prochain outil.
- `Engine.BeginDelete` : barrière de suppression atomique ; aucune écriture task-owned admise ensuite.

## Conventions

- Routes bien séparées par domaine ; l'audit des approbations passe par `/api/intercept/history*`.
- Embedding frontend via `webui_embed.go` (`-tags embedui`). Les tests `*_test.go` du dossier couvrent isolation, SSRF, confinement symlink — les faire tourner après tout changement sensible.
- Garder ce fichier court ; ne pas recopier la liste des routes.
