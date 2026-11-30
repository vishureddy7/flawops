"""Database connection settings for the isolated, local-only lab."""
import os
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)
    password = os.getenv("LAB_DB_PASSWORD")
    if not password:
        raise RuntimeError("LAB_DB_PASSWORD missing; generate the local .env file")
    url = URL.create(
        "postgresql+psycopg", username="sentinel_lab", password=password,
        host="127.0.0.1", port=55432, database="sentinel_lab",
    )
    return create_engine(url, pool_pre_ping=True, connect_args={"connect_timeout": 5})


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session
