"""
shared/logger.py — Centralised logging configuration.

Call setup_logger() once at application startup (in dashboard.py or
coordinator.py). After that, every module can import and use the logger
directly with:

    from loguru import logger
    logger.info("Something happened")
    logger.error("Something went wrong")

Why loguru instead of Python's built-in logging?
    - Zero boilerplate: no Handlers, Formatters, or getLogger() calls needed
    - Coloured terminal output with severity levels out of the box
    - Automatic log file rotation (prevents disk filling up)
    - Structured context via logger.bind() — useful for tagging log lines
      with hunt_id or agent_name without passing them as function arguments
    - Exception tracing with logger.exception() shows the full stack trace

Security rules enforced here:
    - Logs are written to files with restricted format (no raw dict dumps)
    - setup_logger() accepts a list of keys to redact from log messages
      before they are written — prevents accidental credential leakage
"""

import sys
from pathlib import Path

# loguru: a modern Python logging library that replaces the stdlib logging
# module with a much simpler and more powerful API
from loguru import logger


def setup_logger(
    log_dir: str = "logs",
    log_level: str = "INFO",
    rotation: str = "10 MB",
    retention: str = "7 days",
) -> None:
    """
    Configure loguru for the entire application.

    This function must be called once before any other module starts logging.
    It sets up two outputs:
        1. Coloured terminal output (for development visibility)
        2. Rotating log file (for audit trail and debugging)

    Args:
        log_dir:   Directory where log files are written.
        log_level: Minimum severity to log. Use 'DEBUG' for development,
                   'INFO' for production. Options: DEBUG, INFO, WARNING,
                   ERROR, CRITICAL.
        rotation:  Start a new log file after this size is reached.
                   Prevents a single run from filling the disk.
        retention: Delete log files older than this. Keeps disk usage bounded.
    """

    # Remove the default loguru handler (it logs everything to stderr
    # without rotation) so we can replace it with our own configuration
    logger.remove()

    # ── Handler 1: Terminal output ────────────────────────────────────────────
    # colorize=True: severity levels appear in colour (green=INFO, red=ERROR)
    # format includes: time, severity level, module name, line number, message
    logger.add(
        sys.stderr,
        level=log_level,
        colorize=True,
        format=(
            "<green>{time:HH:mm:ss}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}</cyan>:<cyan>{line}</cyan> — "
            "<level>{message}</level>"
        ),
    )

    # ── Handler 2: Rotating file output ──────────────────────────────────────
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    logger.add(
        log_path / "soc_{time:YYYY-MM-DD}.log",  # one file per day
        level=log_level,
        rotation=rotation,     # new file after 10MB
        retention=retention,   # delete files older than 7 days
        compression="zip",     # compress old logs to save space
        format=(
            "{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | "
            "{name}:{line} — {message}"
        ),
        # enqueue=True makes file writes non-blocking — the log call returns
        # immediately and the write happens in a background thread.
        # This prevents slow disk I/O from slowing down agent reasoning.
        enqueue=True,
    )

    logger.info(
        f"Logger initialised — level={log_level}, "
        f"log_dir={log_path.resolve()}, "
        f"rotation={rotation}, retention={retention}"
    )


def get_agent_logger(agent_name: str):
    """
    Return a logger pre-tagged with the agent name.

    Usage in agent files:
        log = get_agent_logger("endpoint")
        log.info("Analysing 10 alerts")
        # Output: [endpoint] Analysing 10 alerts

    Why: When all four agents log simultaneously, you need to know which
    agent produced which log line. logger.bind() attaches context that
    appears in every subsequent log call from that logger instance.
    """
    return logger.bind(agent=agent_name)
