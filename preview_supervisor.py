"""Role-aware entrypoint for the preview stack and a dedicated RQ worker service.

SCANNER_ROLE=web runs only Flask and applies database migrations.
SCANNER_ROLE=worker runs only RQ and waits for Postgres/Redis readiness.
The default combined-preview mode preserves the current single-free-service setup.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time
from typing import Mapping

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] scanner-supervisor: %(message)s")

ROLES = {"web", "worker", "combined-preview"}
REQUIRED_ENV = ("DATABASE_URL", "REDIS_URL", "SCANNER_JOB_ENCRYPTION_KEY", "FLASK_SECRET_KEY")


def resolve_role(env: Mapping[str, str] | None = None) -> str:
    source = env if env is not None else os.environ
    role = str(source.get("SCANNER_ROLE") or "combined-preview").strip().lower()
    if role not in ROLES:
        raise ValueError(f"Unsupported SCANNER_ROLE '{role}'.")
    return role


def worker_command(env: Mapping[str, str] | None = None) -> list[str]:
    source = env if env is not None else os.environ
    queue = str(source.get("SCAN_QUEUE_NAME") or "scans").strip()
    redis_url = str(source.get("REDIS_URL") or "").strip()
    if not redis_url:
        raise ValueError("REDIS_URL is required for the worker.")
    if not queue or any(char.isspace() for char in queue):
        raise ValueError("SCAN_QUEUE_NAME must be one non-empty queue name.")
    return ["rq", "worker", "--with-scheduler", "--url", redis_url, queue]


def web_environment(env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = dict(env if env is not None else os.environ)
    source.update({
        "FLASK_ENV": "production",
        "FLASK_RUN_HOST": "0.0.0.0",
        "FLASK_RUN_PORT": str(int(source.get("PORT") or source.get("FLASK_RUN_PORT") or "10000")),
        "SCANNER_ROLE": "web",
    })
    return source


def _normalized_database_url(raw: str) -> str:
    value = raw.strip()
    if value.startswith("postgres://"):
        return "postgresql+psycopg://" + value[len("postgres://"):]
    if value.startswith("postgresql://"):
        return "postgresql+psycopg://" + value[len("postgresql://"):]
    return value


def dependencies_ready(env: Mapping[str, str] | None = None) -> bool:
    """Probe both durable stores before the isolated worker begins consuming jobs."""
    source = env if env is not None else os.environ
    import redis
    from sqlalchemy import create_engine, text

    redis_connection = redis.Redis.from_url(str(source["REDIS_URL"]), socket_connect_timeout=3, socket_timeout=3)
    engine = create_engine(
        _normalized_database_url(str(source["DATABASE_URL"])),
        pool_pre_ping=True,
        connect_args={"connect_timeout": 3},
    )
    try:
        redis_connection.ping()
        with engine.connect() as connection:
            return connection.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        redis_connection.close()
        engine.dispose()


def wait_for_dependencies(env: Mapping[str, str] | None = None) -> bool:
    source = env if env is not None else os.environ
    try:
        attempts = min(max(int(source.get("SCANNER_STARTUP_RETRIES", "30")), 1), 120)
        interval = min(max(float(source.get("SCANNER_STARTUP_RETRY_SECONDS", "2")), .5), 15)
    except (TypeError, ValueError):
        attempts, interval = 30, 2
    for attempt in range(1, attempts + 1):
        try:
            if dependencies_ready(source):
                logging.info("PostgreSQL and Redis are ready for %s.", resolve_role(source))
                return True
        except Exception as exc:
            logging.warning("Dependency preflight %s/%s failed (%s).", attempt, attempts, type(exc).__name__)
        if attempt < attempts:
            time.sleep(interval)
    logging.error("Required dependencies did not become ready; refusing to start the worker.")
    return False


def shutdown_timeout(role: str, env: Mapping[str, str] | None = None) -> float:
    source = env if env is not None else os.environ
    if role != "worker":
        return 8.0
    try:
        configured = float(source.get("SCANNER_WORKER_SHUTDOWN_GRACE_SECONDS", "300"))
    except (TypeError, ValueError):
        configured = 300.0
    return min(max(configured, 1), 300)


def stop_children(children: list[tuple[str, subprocess.Popen]], timeout: float = 8.0) -> None:
    """Request graceful process shutdown, then force-stop only after the shared deadline."""
    for name, child in children:
        if child.poll() is None:
            try:
                child.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass
            logging.info("Sent graceful shutdown to %s process %s.", name, child.pid)
    deadline = time.monotonic() + max(1.0, timeout)
    for name, child in children:
        if child.poll() is None:
            try:
                child.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                logging.error("%s process %s exceeded its shutdown grace; terminating.", name, child.pid)
                try:
                    child.kill()
                except ProcessLookupError:
                    pass
    for name, child in children:
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            logging.error("%s process %s did not stop after kill.", name, child.pid)


def _required_environment() -> bool:
    missing = [key for key in REQUIRED_ENV if not os.getenv(key)]
    if missing:
        logging.error("Missing required environment variables: %s", ", ".join(missing))
        return False
    return True


def _run_supervised(children: list[tuple[str, subprocess.Popen]], role: str) -> int:
    def on_shutdown(_signum, _frame):
        logging.info("Received shutdown signal for %s role.", role)
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, on_shutdown)
    signal.signal(signal.SIGINT, on_shutdown)
    try:
        while True:
            for name, child in children:
                status = child.poll()
                if status is not None:
                    logging.error("%s process exited unexpectedly with code %s.", name, status)
                    return status if status else 1
            time.sleep(1)
    finally:
        stop_children(children, timeout=shutdown_timeout(role))


def main() -> int:
    try:
        role = resolve_role()
    except ValueError as exc:
        logging.error("%s", exc)
        return 2
    if not _required_environment():
        return 2

    env = web_environment()
    queue = env.get("SCAN_QUEUE_NAME", "scans")

    # Schema ownership belongs to the web deployment; an isolated worker never races migrations.
    if role in {"web", "combined-preview"}:
        logging.info("Applying database migrations from the web service.")
        migration = subprocess.run(["flask", "--app", "run.py", "db", "upgrade"], env=env, check=False)
        if migration.returncode:
            logging.error("Database migration failed with exit code %s.", migration.returncode)
            return migration.returncode

    if role == "worker":
        worker_env = dict(env)
        worker_env["SCANNER_ROLE"] = "worker"
        if not wait_for_dependencies(worker_env):
            return 3
        command = worker_command(worker_env)
        logging.info("Starting dedicated RQ worker for queue '%s'.", queue)
        return _run_supervised([("worker", subprocess.Popen(command, env=worker_env))], role="worker")

    children: list[tuple[str, subprocess.Popen]] = []
    if role == "combined-preview":
        worker_env = dict(env)
        worker_env["SCANNER_ROLE"] = "worker"
        children.append(("worker", subprocess.Popen(worker_command(worker_env), env=worker_env)))
    children.append(("web", subprocess.Popen([sys.executable, "run.py"], env=env)))
    logging.info("Started %s; web port=%s, queue=%s.", role, env["FLASK_RUN_PORT"], queue)
    return _run_supervised(children, role=role)


if __name__ == "__main__":
    raise SystemExit(main())
