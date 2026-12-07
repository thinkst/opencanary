import logging
from threading import Event
from unittest.mock import Mock

import pytest
import requests

from opencanary import logger


@pytest.mark.parametrize(
    "handler_class,config,status,expected_timeout",
    [
        (logger.SlackHandler, {}, 200, (3.05, 5)),
        (logger.TeamsHandler, {}, 202, (3.05, 5)),
        (logger.WebhookHandler, {"timeout": 2}, 200, 2),
        (logger.WebhookHandler, {"timeout": None}, 200, (3.05, 5)),
    ],
)
def test_http_alerts_use_background_delivery(
    monkeypatch, handler_class, config, status, expected_timeout
):
    start = Mock()
    monkeypatch.setattr(logger, "reactor", Mock(callWhenRunning=start))
    monkeypatch.setattr(logger, "HTTP_ALERT_QUEUE_SIZE", 1)
    entered_request = Event()
    release_request = Event()
    delivered_next = Event()

    def request(**options):
        if not entered_request.is_set():
            entered_request.set()
            release_request.wait(5)
            raise requests.Timeout()
        response = requests.Response()
        response.status_code = status
        response.close = delivered_next.set
        return response

    send = Mock(side_effect=request)
    monkeypatch.setattr(logger.requests, "request", send)
    handler = handler_class("https://example.test/alerts", **config)
    record = logging.LogRecord("canary", logging.WARNING, "", 0, '{"id":1}', (), None)
    next_record = logging.LogRecord(
        "canary", logging.WARNING, "", 0, '{"id":2}', (), None
    )
    try:
        handler.handle(record)
        send.assert_not_called()
        start.call_args.args[0]()
        assert entered_request.wait(5)

        handler.handle(next_record)
        handler.handle(record)
        assert handler._pending.qsize() == 1
        assert send.call_count == 1

        release_request.set()
        assert delivered_next.wait(5)
        assert send.call_count == 2
        options = send.call_args.kwargs
        assert options["timeout"] == expected_timeout
        assert options["stream"] is True
        if handler_class is logger.WebhookHandler:
            assert options["data"] == {"message": '{"id":2}'}
        else:
            assert "attachments" in options["json"]
    finally:
        release_request.set()
        handler.close()


def test_ignored_webhook_alerts_leave_queue_capacity(monkeypatch):
    start = Mock()
    monkeypatch.setattr(logger, "reactor", Mock(callWhenRunning=start))
    monkeypatch.setattr(logger, "HTTP_ALERT_QUEUE_SIZE", 1)
    handler = logger.WebhookHandler("https://example.test/alerts", ignore=["ignored"])
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    delivered = Mock()
    monkeypatch.setattr(handler, "_send", delivered)
    try:
        handler.handle(
            logging.makeLogRecord({"levelname": "WARNING", "msg": "ignored"})
        )
        handler.handle(
            logging.makeLogRecord({"levelname": "WARNING", "msg": "accepted"})
        )
        start.call_args.args[0]()
        handler.close()
        delivered.assert_called_once_with(
            "POST", handler.url, 200, data={"message": "WARNING accepted"}
        )
    finally:
        handler.close()


def test_http_alert_shutdown_discards_queued_alerts_after_grace_period(monkeypatch):
    start = Mock()
    monkeypatch.setattr(logger, "reactor", Mock(callWhenRunning=start))
    monkeypatch.setattr(logger, "HTTP_ALERT_SHUTDOWN_TIMEOUT", 0.05)
    handler = logger.WebhookHandler("https://example.test/alerts")
    entered = Event()
    release = Event()

    def deliver(*args, **kwargs):
        entered.set()
        assert release.wait(5)

    send = Mock(side_effect=deliver)
    monkeypatch.setattr(handler, "_send", send)
    start.call_args.args[0]()
    try:
        handler.handle(logging.makeLogRecord({"msg": "first"}))
        assert entered.wait(5)
        handler.handle(logging.makeLogRecord({"msg": "queued"}))
        handler.close()
        assert handler._worker.is_alive()
    finally:
        release.set()
        handler.close()
        handler._worker.join(5)
    assert not handler._worker.is_alive()
    send.assert_called_once_with("POST", handler.url, 200, data={"message": "first"})
