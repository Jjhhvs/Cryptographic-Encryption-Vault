"""
Logging module for the Cryptographic Encryption Vault.

Provides centralized, security-conscious execution logging to both the
`logs/vault.log` file and optional console output. Sensitive secrets such as
master passphrases and raw encryption keys must NEVER be passed to the logger.
"""

from __future__ import annotations

import logging
from pathlib import Path

# Default log file location inside the project root
PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
DEFAULT_LOG_FILE = DEFAULT_LOG_DIR / "vault.log"

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def get_logger(
    name: str = "cryptographic_vault",
    log_file: str | Path | None = None,
    level: int = logging.INFO,
) -> logging.Logger:
    """
    Create or retrieve a configured logger that writes execution logs to disk.

    Args:
        name: Logger namespace name.
        log_file: Optional custom path for the log file. Defaults to `logs/vault.log`.
        level: Minimum logging level (defaults to logging.INFO).

    Returns:
        Configured `logging.Logger` instance.
    """
    target_log_path = Path(log_file) if log_file is not None else DEFAULT_LOG_FILE
    target_log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    resolved_target = str(target_log_path.resolve())

    # Avoid attaching duplicate FileHandlers for the same target log file
    for handler in list(logger.handlers):
        if isinstance(handler, logging.FileHandler):
            if Path(handler.baseFilename).resolve() == Path(resolved_target):
                return logger
            # Replace stale handler if caller requested a different log file
            logger.removeHandler(handler)
            handler.close()

    file_handler = logging.FileHandler(resolved_target, mode="a", encoding="utf-8")
    file_handler.setLevel(level)
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
    logger.addHandler(file_handler)

    return logger


def read_recent_logs(
    log_file: str | Path | None = None,
    max_lines: int = 50,
) -> list[str]:
    """
    Read the most recent lines from the vault execution log file.

    Args:
        log_file: Optional path to the log file. Defaults to `logs/vault.log`.
        max_lines: Maximum number of trailing log lines to return.

    Returns:
        A list of log lines (without trailing newline characters).
    """
    target_log_path = Path(log_file) if log_file is not None else DEFAULT_LOG_FILE
    if not target_log_path.exists():
        return []

    if max_lines <= 0:
        return []

    with target_log_path.open("r", encoding="utf-8", errors="replace") as handle:
        lines = [line.rstrip("\r\n") for line in handle]

    return lines[-max_lines:]
