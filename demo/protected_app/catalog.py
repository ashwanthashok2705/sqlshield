"""Disposable demo data. Only this adapter opens SQLite, after the gate permits."""

import sqlite3
from pathlib import Path

PRODUCTS = [(1, "Notebook", 5.0), (2, "Coffee mug", 8.0), (3, "Desk lamp", 24.0)]
SEARCH_SQL = "SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?"


class Catalog:
    def __init__(self, database: str):
        self.database = database

    def search(self, text: str) -> list[dict]:
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database, timeout=1.0)
        try:
            with connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL)"
                )
                connection.executemany("INSERT OR IGNORE INTO products (id, name, price) VALUES (?, ?, ?)", PRODUCTS)
                # Escaping wildcard characters affects only a bound value, never SQL structure.
                literal = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                rows = connection.execute(SEARCH_SQL, ("%" + literal + "%", 20)).fetchall()
                return [{"id": row[0], "name": row[1], "price": row[2]} for row in rows]
        finally:
            connection.close()
