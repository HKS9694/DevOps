import os

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


def database_url() -> str:
    """DATABASE_URL, or one built from DB_HOST/DB_NAME/DB_USER/DB_PASSWORD (what the platform injects:
    the password arrives as its own secret, and special characters in it are escaped correctly).
    TLS is required for a built URL unless DB_SSLMODE says otherwise."""
    url = os.environ.get("DATABASE_URL")
    if url:
        return url
    host = os.environ.get("DB_HOST")
    if not host:
        return "sqlite:///./local.db"
    from sqlalchemy.engine import URL
    return URL.create("postgresql+psycopg2", username=os.environ.get("DB_USER", ""), password=os.environ.get("DB_PASSWORD", ""),
                      host=host, port=int(os.environ.get("DB_PORT", "5432")), database=os.environ.get("DB_NAME", "app"),
                      query={"sslmode": os.environ.get("DB_SSLMODE", "require")}).render_as_string(hide_password=False)


def make_engine(url: str | None = None):
    url = url or database_url()
    if url.startswith("sqlite") and ":memory:" in url:
        return create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url)


engine = make_engine()
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
