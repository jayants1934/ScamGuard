import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import scrypt
from hmac import compare_digest
from pathlib import Path
from secrets import token_bytes
from uuid import uuid4


USERNAME = re.compile(r"[A-Za-z0-9_-]{3,32}")
MAX_SIGN_IN_ATTEMPTS = 8
SIGN_IN_WINDOW = 60


@dataclass(frozen=True)
class Account:
    id: int
    username: str
    display_name: str | None = None


@contextmanager
def database_connection(path: Path):
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection


def password_digest(password: str, salt: bytes) -> bytes:
    # OWASP's 32 MiB scrypt configuration.
    return scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2, dklen=32)


class AccountStore:
    def __init__(self, path: Path):
        self.path = path

    @contextmanager
    def _connection(self):
        with database_connection(self.path) as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    attempt_window INTEGER NOT NULL DEFAULT 0
                )
            """)
            yield connection

    def create(self, username: str, password: str) -> Account:
        username = username.strip()
        if not USERNAME.fullmatch(username):
            raise ValueError("Use 3–32 letters, numbers, hyphens, or underscores for your username.")
        if not 15 <= len(password) <= 128:
            raise ValueError("Use a password of 15–128 characters.")
        salt = token_bytes(16)
        digest = password_digest(password, salt)
        with self._connection() as connection:
            row = connection.execute(
                """
                INSERT INTO accounts (username, salt, password_hash) VALUES (?, ?, ?)
                ON CONFLICT(username) DO NOTHING
                RETURNING id, username
                """,
                (username, salt, digest),
            ).fetchone()
        if row is None:
            raise ValueError("That username is already in use.")
        return Account(row["id"], row["username"])

    def sign_in(self, username: str, password: str) -> Account | None:
        username = username.strip()
        if not USERNAME.fullmatch(username) or not 15 <= len(password) <= 128:
            return None

        now = int(time.time())
        expired = now - SIGN_IN_WINDOW
        # Reserve an attempt atomically before hashing, including across browser sessions.
        with self._connection() as connection:
            row = connection.execute(
                """
                UPDATE accounts
                SET attempts = CASE WHEN attempt_window <= ? THEN 1 ELSE attempts + 1 END,
                    attempt_window = CASE WHEN attempt_window <= ? THEN ? ELSE attempt_window END
                WHERE username = ? AND length(password_hash) > 0 AND (attempt_window <= ? OR attempts < ?)
                RETURNING id, username, salt, password_hash
                """,
                (expired, expired, now, username, expired, MAX_SIGN_IN_ATTEMPTS),
            ).fetchone()
        if row is None or not compare_digest(password_digest(password, row["salt"]), row["password_hash"]):
            return None

        with self._connection() as connection:
            connection.execute("UPDATE accounts SET attempts = 0 WHERE id = ?", (row["id"],))
        return Account(row["id"], row["username"])

    def from_social_identity(self, issuer: str, subject: str, display_name: str) -> Account:
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS social_identities (
                    issuer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    account_id INTEGER NOT NULL UNIQUE REFERENCES accounts(id),
                    PRIMARY KEY (issuer, subject)
                )
            """)
            row = connection.execute(
                """
                SELECT accounts.id, accounts.username
                FROM social_identities JOIN accounts ON accounts.id = social_identities.account_id
                WHERE issuer = ? AND subject = ?
                """,
                (issuer, subject),
            ).fetchone()
            if row is None:
                # Internal usernames exceed the local-account limit, and social accounts have no password.
                username = f"social-{uuid4().hex}"
                row = connection.execute(
                    "INSERT INTO accounts (username, salt, password_hash) VALUES (?, ?, ?) RETURNING id, username",
                    (username, b"", b""),
                ).fetchone()
                connection.execute(
                    "INSERT INTO social_identities (issuer, subject, account_id) VALUES (?, ?, ?)",
                    (issuer, subject, row["id"]),
                )
        return Account(row["id"], row["username"], display_name)
