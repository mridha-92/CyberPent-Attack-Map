# Knowledge Graph Curation & Review Queue Workflow (GitHub-Only Mode)

This project runs in **Option 2 (GitHub-only static JSON)** mode. There is no running database server, and public pages/endpoints serve **only approved, non-restricted records** compiled under `public/data/kg/`.

## How Data Is Separated
- **Public static artifacts (`public/data/kg/`)** — Published to GitHub Pages and mirrored by read-only `GET /api/kg/*` routes:
  - `manifest.json` (data versions, SHA-256 provenance, counts, shard index)
  - `search-index.json` (searchable entities & aliases)
  - `edges-compact.json` (compact typed relationship graph for named paths & map highlights)
  - `details/<type>.json` (lazy dictionary-packed attributes, metrics, and cited evidence)
- **Private / Curation review files (`data/curation/`)** — Never published in `public/data/kg/` and never served by public API routes:
  - `attack-merge-candidates.json` (colliding official ATT&CK aliases queued for human review)
  - `vuln-merge-candidates.json` (possible vendor matches after corporate suffix normalization)
  - `raw-snapshots-attack.json` & `raw-snapshots-vulns.json` (upstream URLs, licenses, versions, and SHA-256 checksums)

## Identity & Review Rules
1. **Never auto-merge on name similarity alone.** Duplicate candidates are queued as `status: "pending"`.
2. **Aliases may collide.** Search returns all distinct entities matching an alias along with each alias's source.
3. **Revoked & deprecated records stay.** They remain flagged with `status` and linked via `replaced_by` where official replacements exist.
4. **Never fabricate `group -> CVE` exploitation edges.** Shared techniques indicate taxonomy overlap only, never proof of exploitation.

## Reviewing & Reverting Changes via Git Pull Requests
1. Run the ingestion and shard build pipeline locally or via GitHub Actions:
   ```bash
   npx tsx scripts/build-attack-kg.ts
   npx tsx scripts/build-vuln-kg.ts
   npx tsx scripts/build-kg-shards.ts
   npx tsx --test tests/stage1-schema.test.ts tests/stage2-attack-ingest.test.ts tests/stage3-vuln-ingest.test.ts tests/stage4-query-api.test.ts
   ```
2. Inspect pending matches in `data/curation/*-merge-candidates.json`.
3. Update curated decisions via a **Git Pull Request** (requiring reviewer approval on protected `main` branches).
4. Git commit history provides the full audit trail (who changed what and when), and any change can be reverted cleanly with `git revert <commit>`.
