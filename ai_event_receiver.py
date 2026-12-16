import os
import secrets
import sqlite3
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

import ai_auto_watch as ai

TOKEN = os.environ["AI_EVENT_TOKEN"]
QUEUE_PATH = ai.STATE_DIR / "event_queue.sqlite3"

wake_event = threading.Event()
stop_event = threading.Event()


def connect_queue():
    return sqlite3.connect(QUEUE_PATH, timeout=10)


def init_queue():
    ai.STATE_DIR.mkdir(parents=True, exist_ok=True)

    with connect_queue() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jobs (
                email_id INTEGER PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def enqueue(email_id):
    with connect_queue() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO jobs (email_id) VALUES (?)",
            (email_id,)
        )

    wake_event.set()


def next_job():
    with connect_queue() as conn:
        row = conn.execute("""
            SELECT email_id
            FROM jobs
            WHERE status = 'pending'
            ORDER BY created_at, email_id
            LIMIT 1
        """).fetchone()

    return row[0] if row else None


def set_status(email_id, status):
    with connect_queue() as conn:
        conn.execute(
            "UPDATE jobs SET status = ? WHERE email_id = ?",
            (status, email_id)
        )


def analyze_email(email_id):
    config = ai.load_config()
    password = ai.get_saved_password()

    if email_id <= config["start_email_id"]:
        return "skipped"

    conn = ai.connect_db(config["db_host"], password)

    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT status FROM ai_result WHERE email_id = %s",
                (email_id,)
            )

            results = cur.fetchall()

        if results:
            ai.logger.info(
                "Already recorded: email_id=%d", email_id
            )

            if any(r["status"] == "success" for r in results):
                return "done"

            return "failed"

        if not ai.model_is_running():
            raise RuntimeError("Bonsai AI is unavailable")

        row, urls = ai.fetch_email(conn, email_id)

        if row is None:
            raise RuntimeError("Email not found")

        ai.logger.info(
            "AI analysis started: email_id=%d", email_id
        )

        result = ai.analyze_and_record(conn, row, urls)

        return "done" if result == 0 else "failed"

    finally:
        conn.close()


def worker():
    ai.logger.info("AI event worker started")

    while not stop_event.is_set():
        wake_event.clear()

        try:
            email_id = next_job()

            if email_id is None:
                wake_event.wait(timeout=30)
                continue

            status = analyze_email(email_id)
            set_status(email_id, status)

            ai.logger.info(
                "Job finished: email_id=%d, status=%s",
                email_id, status
            )

        except Exception as exc:
            ai.logger.error(
                "Worker error: %s", type(exc).__name__
            )

            stop_event.wait(10)


@asynccontextmanager
async def lifespan(app):
    ai.prepare_logging()
    init_queue()

    stop_event.clear()

    with ai.single_instance():
        thread = threading.Thread(
            target=worker,
            daemon=False
        )

        thread.start()

        try:
            yield
        finally:
            stop_event.set()
            wake_event.set()
            thread.join()


app = FastAPI(
    title="Phishing Mail AI Receiver",
    lifespan=lifespan
)


class MailEvent(BaseModel):
    email_id: int = Field(gt=0)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/event")
def receive_event(
    event: MailEvent,
    authorization: str = Header(default="")
):
    if not secrets.compare_digest(
        authorization, f"Bearer {TOKEN}"
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    enqueue(event.email_id)

    ai.logger.info(
        "Event received: email_id=%d",
        event.email_id
    )

    return {
        "status": "received",
        "email_id": event.email_id
    }