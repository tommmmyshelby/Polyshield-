# Polyshield

**Polyshield: A Polyglot File Detector**: B.Tech final-year project (23ITD415), Amal Jyothi College of Engineering.

A *polyglot file* is a single file that is valid in two or more file formats at once, for example an image that is also a ZIP archive. Upload filters that check only the extension, MIME type or first bytes can be fooled by such files. Polyshield:

1. analyses every uploaded file statically (signatures, structure, entropy, independent parser validation);
2. decides whether it is a polyglot, with the evidence for that decision;
3. scores its risk with a machine-learning model;
4. sends only suspicious or uncertain files to an isolated, format-matched sandbox (CAPEv2);
5. combines static and behavioural evidence into a final verdict and report.

## Status

Phase II implementation in progress. Build step 2 (the rules engine) is complete: every upload
goes through the stages `intake → identify → static → validate → polyglot` and gets one of six
polyglot labels:

| Label | Meaning |
|---|---|
| confirmed | real parsers accept the whole file as two unrelated formats, both cleanly |
| likely | the same, but one parser had to repair or tolerate damage |
| possible | one format is accepted; there is real evidence of a second that no parser accepts |
| embedded | a valid file of another format is stored inside (not a polyglot) |
| uncertain | the rules cannot decide (nothing supported is accepted, or evidence is missing) |
| not_detected | only one interpretation |

Results: `GET /api/analyses/<id>`, `/api/analyses/<id>/static` and `/api/analyses/<id>/polyglot`.

## Development setup (WSL2 / Ubuntu 24.04)

```bash
uv sync                      # create .venv and install dependencies
cp .env.example .env         # then edit SECRET_KEY etc.
uv run pytest                # run tests
uv run ruff check .          # lint
uv run flask --app wsgi db upgrade  # create/update the database tables
uv run flask --app wsgi run  # start the web app at http://127.0.0.1:5000

# in a second terminal: the background worker plus the 5-minute stuck-job checker
uv run celery -A celery_worker worker -B -Q static --loglevel=info
```

Services needed: PostgreSQL and Redis (with `appendonly yes` so queued jobs survive restarts).

Samples, datasets and the quarantine live in `~/polyshield-data/`, never inside this repository.

## Author

Tom Shinjo Thomas (AJC23IT038). Guide: Ms. Jincy Lukose.
