# Rulebook Preset: Software Developer

## What I want to clean
- Rebuildable build directories (`node_modules`, `target`, `dist`, `build`, `.next`, `.nuxt`, `.venv`, `venv`, `bin`, `obj`, `.gradle`) in projects untouched for more than 14 days.
- Downloaded OS ISOs, old installers (`.exe`, `.msi`, `.zip`, `.tar.gz`), and extracted archives in `Downloads` older than 30 days.
- Old local datasets, model checkpoints, or Docker tarballs I forgot in `Downloads` or `Temp`.

## Never touch (Hard Keep)
- Source code, `.git` repositories, `.env` files, SSH/GPG keys, certificates, or local SQLite/Postgres databases.
- Active repositories touched in the last 14 days.
- Anything inside folders containing "Backup", "Secrets", "Keys", or "Work-Archive".
