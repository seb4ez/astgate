# Pattern: adding except RuntimeError with print or logger.debug and no re-raise (after)
import logging

logger = logging.getLogger(__name__)


def flush_metrics(sink: object) -> None:
    try:
        sink.flush()
    except RuntimeError as exc:
        print(exc)


def notify_heartbeat(sink: object) -> None:
    try:
        sink.ping()
    except RuntimeError as exc:
        logger.debug("heartbeat failed: %s", exc)
