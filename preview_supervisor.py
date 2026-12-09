"""Temporary free-preview supervisor for Flask and the RQ worker."""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] preview-supervisor: %(message)s")


def stop_children(children: list[subprocess.Popen], timeout: float = 8.0) -> None:
    for child in children:
        if child.poll() is None:
            try:
                child.terminate()
            except ProcessLookupError:
                pass
    deadline = time.monotonic() + timeout
    for child in children:
        if child.poll() is None:
            try:
                child.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    child.kill()
                except ProcessLookupError:
                    pass
    for child in children:
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            logging.error("Child process %s did not stop", child.pid)


def main() -> int:
    required = ("DATABASE_URL", "REDIS_URL", "SCANNER_JOB_ENCRYPTION_KEY", "FLASK_SECRET_KEY")
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        logging.error("Missing required environment variables: %s", ", ".join(missing))
        return 2

    web_env = os.environ.copy()
    web_env.update({
        "FLASK_ENV": "production",
        "FLASK_RUN_HOST": "0.0.0.0",
        "FLASK_RUN_PORT": str(int(web_env.get("PORT") or "10000")),
        "SCANNER_ROLE": "web",
    })

    logging.info("Applying database migrations")
    migration = subprocess.run(
        ["flask", "--app", "run.py", "db", "upgrade"],
        env=web_env,
        check=False,
    )
    if migration.returncode:
        logging.error("Database migration failed with exit code %s", migration.returncode)
        return migration.returncode

    worker_env = web_env.copy()
    worker_env["SCANNER_ROLE"] = "worker"
    queue_name = worker_env.get("SCAN_QUEUE_NAME", "scans")
    worker_command = [
        "rq", "worker", "--with-scheduler", "--url",
        worker_env["REDIS_URL"], queue_name,
    ]
    children: list[tuple[str, subprocess.Popen]] = []

    def on_shutdown(_signum, _frame):
        logging.info("Received shutdown signal")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, on_shutdown)
    signal.signal(signal.SIGINT, on_shutdown)

    try:
        worker = subprocess.Popen(worker_command, env=worker_env)
        children.append(("worker", worker))
        web = subprocess.Popen([sys.executable, "run.py"], env=web_env)
        children.append(("web", web))
        logging.info("Started web on port %s and RQ queue %s", web_env["FLASK_RUN_PORT"], queue_name)

        while True:
            for name, child in children:
                status = child.poll()
                if status is not None:
                    logging.error("%s process exited unexpectedly with code %s", name, status)
                    return status or 1
            time.sleep(1)
    finally:
        stop_children([child for _, child in children])


if __name__ == "__main__":
    raise SystemExit(main())
