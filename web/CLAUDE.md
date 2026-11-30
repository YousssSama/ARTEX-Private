# web/ — frontend

Chargé à la demande dans `web/`. **Next.js 16 / React 19**, embarqué dans le binaire Go via `-tags embedui` (`server/webui_embed.go`).

## Structure

- `src/app/` — routes App Router : `(auth)`, `(external)`, `(main)`.
- `src/components/` — composants (panneaux findings, trafic, graphe d'exploration, éditeurs…).
- `src/lib`, `src/hooks`, `src/stores`, `src/config`, `src/i18n`, `src/styles`.
- `proxy.ts` — le dev reverse-proxy `/api` vers le backend `:8787`.

## Commandes (depuis `web/`)

- Dev : `npm run dev` (ou `./dev.sh` à la racine lance tout l'ensemble).
- Lint/format : `npm run check` (Biome) ; auto-fix : `npm run check:fix`.
- Build : `npm run build` ; build statique export : `npm run build:static`.
- Tests : `npm run test:polling`, `test:replay`, `test:tamper-hooks`, `test:upload`, `test:traffic-stream`.
- Presets de thème générés : `npm run generate:presets` (ne pas éditer la sortie à la main).

## Conventions

- Outil unique **Biome** pour lint + format (pas ESLint/Prettier). Lancer `npm run check` avant commit.
- i18n : passer par `src/i18n`, pas de chaînes en dur.
- Garder ce fichier court.
