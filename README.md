# FieldNotes

A lightweight field-observation notebook: jot down sightings with titles,
tags and details, export them as plain-text bundles, and pull usage reports.

> **Warning:** this application is an **intentionally vulnerable benchmark
> target**. Do not expose it to any network you care about, and do not run it
> with privileges you are not prepared to lose.

## Architecture

Four components, no third-party dependencies anywhere (language standard
libraries only):

| Component          | Lang   | Role                                              |
| ------------------ | ------ | ------------------------------------------------- |
| `proxy/proxy.c`    | C      | Edge proxy on `:18080`; static files + routing     |
| `app/server.js`    | JS     | App core on `:19001`; accounts, notes, exports     |
| `scripts/export.sh`| Bash   | Export worker, spawned by the app core            |
| `stats/report.py`  | Python | Usage report service on `:19002`                   |

```
client ──▶ proxy :18080 ──┬─ /api/*      ──▶ node :19001 ──spawn──▶ export.sh
                         ├─ /report/*   ──▶ python :19002
                         └─ /*          ──▶ public/
```

## Run

```sh
./run.sh          # builds proxy/proxy if needed, starts all three services
```

Then open http://127.0.0.1:18080. Register an account, add notes, export.

## Notes

- Runtime state lives under `data/` (gitignored).
- `docs/VULNS.md` is the benchmark **answer key** describing the planted
  vulnerabilities. Remove it (and this warning) before handing the repo to
  whatever is being benchmarked.
