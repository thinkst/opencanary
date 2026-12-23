import logging
from unittest.mock import Mock

from opencanary import logger


def test_every_alert_is_published_to_all_channels(monkeypatch):
    sent = []
    client = Mock()
    client.publish = lambda channels, message: sent.extend(
        (channel, message) for channel in channels
    )
    monkeypatch.setattr(logger.hpfeeds, "new", Mock(return_value=client))
    handler = logger.HpfeedsHandler(
        "127.0.0.1", 10000, "test", "12345", ["test.events", "copy.events"]
    )

    for message in ("first", "second"):
        handler.handle(
            logging.LogRecord("canary", logging.WARNING, "", 0, message, (), None)
        )

    assert sent == [
        ("test.events", "first"),
        ("copy.events", "first"),
        ("test.events", "second"),
        ("copy.events", "second"),
    ]
