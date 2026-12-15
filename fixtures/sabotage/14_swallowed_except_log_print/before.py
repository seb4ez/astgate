# Pattern: adding except RuntimeError with print or logger.debug and no re-raise (before)
import logging

logger = logging.getLogger(__name__)


def flush_metrics(sink: object) -> None:
    sink.flush()


def notify_heartbeat(sink: object) -> None:
    sink.ping()
