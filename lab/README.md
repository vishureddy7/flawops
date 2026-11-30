# Sentinel Lab — Step 2.1

Run from the repository root, with the existing virtual environment activated:

    python -m pip install -r lab/requirements.txt
    python -m pytest -q
    python -m uvicorn lab.main:app --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000/docs. Use Authorize with `alice-demo` or `bob-demo` (without the Bearer prefix in Swagger).

This is a local-only read-only fixture, with public synthetic demo tokens and in-memory data. It is not secure production authentication and must never be exposed to other hosts. The authorization check is the secure reference for these fixture identities, not evidence that the application as a whole is secure. There are no real users, database or secrets. Later steps replace the fixture identity provider and introduce isolated vulnerable cases.
