from pathlib import Path


def read_document(root: Path, name: str):
    base = root.resolve(strict=True)
    if name not in {"summary.txt", "notes.txt"}:
        raise ValueError("Unknown document")
    candidate = (base / name).resolve(strict=True)
    if not candidate.is_relative_to(base):
        raise ValueError("Outside document directory")
    return candidate.read_text(encoding="utf-8")
