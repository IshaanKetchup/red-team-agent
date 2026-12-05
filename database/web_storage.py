import json
import sqlite3

from database.storage import DB_PATH


def initialize_web_table(conn=None):
    own_connection = conn is None
    connection = conn or sqlite3.connect(DB_PATH)

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS web_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                host_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                url TEXT NOT NULL,
                status_code INTEGER,
                final_url TEXT,
                title TEXT,
                headers_json TEXT NOT NULL,
                forms_json TEXT NOT NULL,
                links_json TEXT NOT NULL,
                technologies_json TEXT NOT NULL,
                truncated INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                observed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(run_id, host_ip, port)
            )
        """)

        if own_connection:
            connection.commit()
    finally:
        if own_connection:
            connection.close()


def save_web_observations(observations, run_id, conn=None):
    own_connection = conn is None
    connection = conn or sqlite3.connect(DB_PATH)

    try:
        for item in observations:
            connection.execute("""
                INSERT INTO web_observations (
                    run_id, host_ip, port, url, status_code,
                    final_url, title, headers_json, forms_json,
                    links_json, technologies_json, truncated, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, host_ip, port) DO UPDATE SET
                    url = excluded.url,
                    status_code = excluded.status_code,
                    final_url = excluded.final_url,
                    title = excluded.title,
                    headers_json = excluded.headers_json,
                    forms_json = excluded.forms_json,
                    links_json = excluded.links_json,
                    technologies_json = excluded.technologies_json,
                    truncated = excluded.truncated,
                    error = excluded.error,
                    observed_at = CURRENT_TIMESTAMP
            """, (
                run_id,
                item["host_ip"],
                item["port"],
                item["url"],
                item["status_code"],
                item["final_url"],
                item["title"],
                json.dumps(item["headers"]),
                json.dumps(item["forms"]),
                json.dumps(item["links"]),
                json.dumps(item["technologies"]),
                int(item["truncated"]),
                item["error"],
            ))

        if own_connection:
            connection.commit()
    finally:
        if own_connection:
            connection.close()


def get_web_observations(run_id):
    with sqlite3.connect(DB_PATH) as connection:
        rows = connection.execute("""
            SELECT host_ip, port, url, status_code, final_url,
                   title, headers_json, forms_json, links_json,
                   technologies_json, truncated, error
            FROM web_observations
            WHERE run_id = ?
            ORDER BY host_ip, port
        """, (run_id,)).fetchall()

    return [
        {
            "host_ip": row[0],
            "port": row[1],
            "url": row[2],
            "status_code": row[3],
            "final_url": row[4],
            "title": row[5],
            "headers": json.loads(row[6]),
            "forms": json.loads(row[7]),
            "links": json.loads(row[8]),
            "technologies": json.loads(row[9]),
            "truncated": bool(row[10]),
            "error": row[11],
        }
        for row in rows
    ]
