# GitHub Pages Contributor Portal

Source templates and curated contributor metadata for the project's two-page static GitHub Pages portal.

## Pages & Architecture

- `index.html`: simple, visual landing page (<= 350 visible words) explaining what the project is, what already works, how to pick a contributor path, and how to start in 2 minutes.
- `lab.html`: tabbed Research Lab dashboard containing live frontiers, binary decompilation shards, interactive system architecture, knowledge map & safety hazards, mapped cameras, and setup recipes.
- `contributor_tracks.json`: curated milestones, 4 contributor paths, engineering tracks, interactive architecture layers, and onboarding recipes (all referenced paths are validated fail-closed).
- `styles.css`, `app.js`: shared zero-dependency static frontend hydrated by `site-data.json`.
- `tools/research/build_pages_site.py`: standard-library Python generator that compiles live metrics from `a6400_status_data.py`, `knowledge_map`, all five binary shard dashboards, and `src/a6400/targets/`.

Generated artifacts are **not** committed to `main`. GitHub Actions (`.github/workflows/deploy-pages.yml`) builds and publishes `_site/` automatically on every push to `main`.

## Local Preview

```powershell
.\venv\Scripts\python.exe -m tools.research.build_pages_site --serve --port 8080
```

Then open `http://127.0.0.1:8080/` (or `http://127.0.0.1:8080/lab.html`) in your browser. To run the offline integrity check without writing files:

```powershell
.\venv\Scripts\python.exe -m tools.research.build_pages_site --check
```
