"""
Logging configuration for MDFC Triage Sentinel.

Call setup_logging() once at application startup.
Level is controlled by the LOG_LEVEL environment variable (default: INFO).

DEBUG level shows every Azure SDK call, subscription lookup, CVE result,
verdict decision, and DB operation — use it during development.
"""
import logging
import os
import sys


def setup_logging(level: str | None = None) -> None:
    """
    Configure root logger with a timestamped format.

    Args:
        level: Override log level string (DEBUG/INFO/WARNING/ERROR).
               Falls back to LOG_LEVEL env var, then INFO.
    """
    effective_level = (level or os.getenv("LOG_LEVEL", "INFO")).upper()
    numeric = getattr(logging, effective_level, logging.INFO)

    root = logging.getLogger()
    root.setLevel(numeric)

    if root.handlers:
        for h in root.handlers:
            h.setLevel(numeric)
        return

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric)
    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)-8s] %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    root.addHandler(handler)

    third_party_level = numeric if numeric <= logging.DEBUG else logging.WARNING
    logging.getLogger("azure").setLevel(third_party_level)
    logging.getLogger("urllib3").setLevel(third_party_level)
    logging.getLogger("httpx").setLevel(third_party_level)
    logging.getLogger("httpcore").setLevel(third_party_level)
    logging.getLogger("openai").setLevel(third_party_level)

    logging.info("Logging configured at level %s", effective_level)
