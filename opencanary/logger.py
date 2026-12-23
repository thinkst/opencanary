from copy import copy, deepcopy
import simplejson as json
import logging.config
import socket
import hpfeeds
import sys

from datetime import datetime
from logging.handlers import SocketHandler
from queue import Empty, Queue
from threading import Thread, current_thread
from twisted.internet import reactor
import requests

from opencanary.iphelper import check_ip

HTTP_ALERT_QUEUE_SIZE = 128
HTTP_ALERT_REQUEST_TIMEOUT = (3.05, 5)
HTTP_ALERT_SHUTDOWN_TIMEOUT = 5


class Singleton(type):
    _instances = {}

    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super(Singleton, cls).__call__(*args, **kwargs)
        return cls._instances[cls]


def getLogger(config):
    try:
        d = config.getVal("logger")
    except Exception:
        print("Error: config does not have 'logger' section", file=sys.stderr)
        exit(1)

    classname = d.get("class", None)
    if classname is None:
        print("Logger section is missing the class key.", file=sys.stderr)
        exit(1)

    LoggerClass = globals().get(classname, None)
    if LoggerClass is None:
        print("Logger class (%s) is not defined." % classname, file=sys.stderr)
        exit(1)

    kwargs = d.get("kwargs", None)
    if kwargs is None:
        print("Logger section is missing the kwargs key.", file=sys.stderr)
        exit(1)
    try:
        logger = LoggerClass(config, **kwargs)
    except Exception as e:
        print("An error occurred initialising the logger class", file=sys.stderr)
        print(e)
        exit(1)

    return logger


class LoggerBase(object):
    LOG_BASE_BOOT = 1000
    LOG_BASE_MSG = 1001
    LOG_BASE_DEBUG = 1002
    LOG_BASE_ERROR = 1003
    LOG_BASE_PING = 1004
    LOG_BASE_CONFIG_SAVE = 1005
    LOG_BASE_EXAMPLE = 1006
    LOG_FTP_LOGIN_ATTEMPT = 2000
    LOG_FTP_AUTH_ATTEMPT_INITIATED = 2001
    LOG_HTTP_GET = 3000
    LOG_HTTP_POST_LOGIN_ATTEMPT = 3001
    LOG_HTTP_UNIMPLEMENTED_METHOD = 3002
    LOG_HTTP_REDIRECT = 3003
    LOG_SSH_NEW_CONNECTION = 4000
    LOG_SSH_REMOTE_VERSION_SENT = 4001
    LOG_SSH_LOGIN_ATTEMPT = 4002
    LOG_SMB_FILE_OPEN = 5000
    LOG_PORT_SYN = 5001
    LOG_PORT_NMAPOS = 5002
    LOG_PORT_NMAPNULL = 5003
    LOG_PORT_NMAPXMAS = 5004
    LOG_PORT_NMAPFIN = 5005
    LOG_TELNET_LOGIN_ATTEMPT = 6001
    LOG_TELNET_CONNECTION_MADE = 6002
    LOG_HTTPPROXY_LOGIN_ATTEMPT = 7001
    LOG_MYSQL_LOGIN_ATTEMPT = 8001
    LOG_MSSQL_LOGIN_SQLAUTH = 9001
    LOG_MSSQL_LOGIN_WINAUTH = 9002
    LOG_MYSQL_CONNECTION_MADE = 9003
    LOG_TFTP = 10001
    LOG_NTP_MONLIST = 11001
    LOG_VNC = 12001
    LOG_SNMP_CMD = 13001
    LOG_RDP = 14001
    LOG_SIP_REQUEST = 15001
    LOG_GIT_CLONE_REQUEST = 16001
    LOG_REDIS_COMMAND = 17001
    LOG_TCP_BANNER_CONNECTION_MADE = 18001
    LOG_TCP_BANNER_KEEP_ALIVE_CONNECTION_MADE = 18002
    LOG_TCP_BANNER_KEEP_ALIVE_SECRET_RECEIVED = 18003
    LOG_TCP_BANNER_KEEP_ALIVE_DATA_RECEIVED = 18004
    LOG_TCP_BANNER_DATA_RECEIVED = 18005
    LOG_LLMNR_QUERY_RESPONSE = 19001
    LOG_MONGODB_LOGIN_ATTEMPT = 20001
    LOG_USER_0 = 99000
    LOG_USER_1 = 99001
    LOG_USER_2 = 99002
    LOG_USER_3 = 99003
    LOG_USER_4 = 99004
    LOG_USER_5 = 99005
    LOG_USER_6 = 99006
    LOG_USER_7 = 99007
    LOG_USER_8 = 99008
    LOG_USER_9 = 99009

    def sanitizeLog(self, logdata):
        logdata["node_id"] = self.node_id
        logdata["local_time"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
        logdata["utc_time"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
        logdata["local_time_adjusted"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")
        if "src_host" not in logdata:
            logdata["src_host"] = ""
        if "src_port" not in logdata:
            logdata["src_port"] = -1
        if "dst_host" not in logdata:
            logdata["dst_host"] = ""
        if "dst_port" not in logdata:
            logdata["dst_port"] = -1
        if "logtype" not in logdata:
            logdata["logtype"] = self.LOG_BASE_MSG
        if "logdata" not in logdata:
            logdata["logdata"] = {}
        return logdata


class PyLogger(LoggerBase):
    """
    Generic python logging
    """

    __metaclass__ = Singleton

    def __init__(self, config, handlers, formatters={}):
        self.node_id = config.getVal("device.node_id")

        # Build config dict to initialise
        # Ensure all handlers don't drop logs based on severity level
        for h in handlers:
            handlers[h]["level"] = "NOTSET"

        logconfig = {
            "version": 1,
            "formatters": formatters,
            "handlers": handlers,
            # initialise all defined logger handlers
            "loggers": {self.node_id: {"handlers": handlers.keys()}},
        }

        try:
            logging.config.dictConfig(logconfig)
        except Exception as e:
            print("Invalid logging config", file=sys.stderr)
            print(type(e))
            print(e)
            exit(1)

        # Check if ignorelist is populated
        self.ip_ignorelist = config.getVal("ip.ignorelist", default=[])
        self.logtype_ignorelist = config.getVal("logtype.ignorelist", default=[])

        self.logger = logging.getLogger(self.node_id)

    def error(self, data):
        data["local_time"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
        msg = "[ERR] %r" % json.dumps(data, sort_keys=True)
        print(msg, file=sys.stderr)
        self.logger.warn(msg)

    def log(self, logdata, retry=True):
        logdata = self.sanitizeLog(logdata)
        # Log only if not in ignorelist
        notify = True
        if "src_host" in logdata:
            for ip in self.ip_ignorelist:
                if check_ip(logdata["src_host"], ip) is True:
                    notify = False
                    break

        if "logtype" in logdata and logdata["logtype"] in self.logtype_ignorelist:
            notify = False

        if notify is True:
            self.logger.warn(json.dumps(logdata, sort_keys=True))


class SocketJSONHandler(SocketHandler):
    """Emits JSON messages over TCP delimited by newlines ('\n')"""

    def makeSocket(self, timeout=1):
        s = SocketHandler.makeSocket(self, timeout)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        return s

    def __init__(self, *args, **kwargs):
        SocketHandler.__init__(self, *args, **kwargs)
        self.retryStart = 0
        self.retryMax = 0
        self.retryFactor = 0

    def send(self, s, attempt=0):
        if attempt >= 10:
            print("Dropping log message due to too many failed sends")
            return

        if self.sock is None:
            self.createSocket()

        if self.sock:
            try:
                # TODO: Weirdly, one the other ends drops the
                # connection for the next msg, sendall still reports
                # successful write on a disconnected socket but then
                # on subsequent writes it fails correctly.
                self.sock.sendall(s.encode("utf-8"))
                return
            except socket.error:
                self.sock.close()
                self.sock = None

        # Here, we've failed to send s so retry
        reactor.callLater(1.5, lambda x: self.send(s, attempt + 1), None)

    def makePickle(self, record):
        return record.getMessage() + "\n"


class HpfeedsHandler(logging.Handler):
    def __init__(self, host, port, ident, secret, channels):
        logging.Handler.__init__(self)
        self.host = str(host)
        self.port = int(port)
        self.ident = str(ident)
        self.secret = str(secret)
        self.channels = [str(channel) for channel in channels]
        hpc = hpfeeds.new(self.host, self.port, self.ident, self.secret)
        hpc.subscribe(channels)
        self.hpc = hpc

    def emit(self, record):
        try:
            msg = self.format(record)
            self.hpc.publish(self.channels, msg)
        except:  # noqa: E722
            print("Error on publishing to server")


class HTTPAlertHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        # Reserve a slot for the shutdown marker even when the alert queue is full.
        self._pending = Queue(maxsize=HTTP_ALERT_QUEUE_SIZE + 1)
        self._queue_full = False
        self._worker = None
        # twistd loads the application and its handlers before daemonizing.
        reactor.callWhenRunning(self._start_worker)

    def _start_worker(self):
        with self.lock:
            if not self._closed and self._worker is None:
                self._worker = Thread(target=self._deliver_pending, daemon=True)
                self._worker.start()

    def _prepare(self, record):
        return copy(record)

    def emit(self, record):
        with self.lock:
            if self._closed:
                return
            try:
                alert = self._prepare(record)
            except Exception:
                self.handleError(record)
                return
            if alert is None:
                return
            if self._pending.qsize() >= HTTP_ALERT_QUEUE_SIZE:
                if not self._queue_full:
                    self._queue_full = True
                    print(
                        f"{type(self).__name__} queue full, dropping alerts",
                        file=sys.stderr,
                    )
            else:
                self._pending.put_nowait(alert)
                self._queue_full = False

    def _deliver_pending(self):
        while True:
            alert = self._pending.get()
            if alert is None:
                return
            try:
                self._deliver(alert)
            except Exception as error:
                print(
                    f"{type(self).__name__} delivery failed ({type(error).__name__})",
                    file=sys.stderr,
                )

    def _send(self, method, url, expected_status, **options):
        if options.get("timeout") is None:
            options["timeout"] = HTTP_ALERT_REQUEST_TIMEOUT
        options.setdefault("stream", True)
        with requests.request(method=method, url=url, **options) as response:
            if response.status_code != expected_status:
                print(
                    f"{type(self).__name__} received HTTP {response.status_code}, "
                    f"expected {expected_status}",
                    file=sys.stderr,
                )

    def close(self):
        with self.lock:
            if self._closed:
                return
            super().close()
            worker = self._worker
            if worker is not None:
                self._pending.put_nowait(None)
        if worker is not None:
            if worker is current_thread():
                return
            worker.join(HTTP_ALERT_SHUTDOWN_TIMEOUT)
            if not worker.is_alive():
                return

        # The worker may still be inside a request. Discard its remaining queue.
        while True:
            try:
                self._pending.get_nowait()
            except Empty:
                break
        if worker is not None:
            self._pending.put_nowait(None)


class SlackHandler(HTTPAlertHandler):
    def __init__(self, webhook_url):
        self.webhook_url = webhook_url
        super().__init__()

    def generate_msg(self, alert):
        msg = {}
        msg["pretext"] = "OpenCanary Alert"
        data = json.loads(alert.msg)
        msg["fields"] = []
        for k, v in data.items():
            msg["fields"].append(
                {"title": k, "value": json.dumps(v) if type(v) is dict else v}
            )
        return {"attachments": [msg]}

    def _deliver(self, record):
        data = self.generate_msg(record)
        self._send("POST", self.webhook_url, 200, json=data)


class TeamsHandler(HTTPAlertHandler):
    def __init__(self, webhook_url):
        self.webhook_url = webhook_url
        super().__init__()

    def message(self, data):
        return {
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "$schema": "https://adaptivecards.io/schemas/adaptive-card.json",
                        "version": "1.5",
                        "body": [
                            {
                                "type": "ColumnSet",
                                "columns": [
                                    {
                                        "type": "Column",
                                        "width": "auto",
                                        "items": [
                                            {
                                                "type": "Image",
                                                "url": "https://resources.canary.tools/images/open-canary-green_logo.png",
                                                "width": "82px",
                                                "horizontalAlignment": "Left",
                                            }
                                        ],
                                    },
                                    {
                                        "type": "Column",
                                        "items": [
                                            {
                                                "type": "TextBlock",
                                                "text": "\u00a0",
                                                "size": "Small",
                                            },
                                            {
                                                "type": "TextBlock",
                                                "text": "OpenCanary Alert",
                                                "weight": "Bolder",
                                                "size": "ExtraLarge",
                                            },
                                        ],
                                    },
                                ],
                            },
                            {"type": "FactSet", "facts": self.facts(data)},
                        ],
                    },
                }
            ]
        }

    def facts(self, data, prefix=None):
        facts = []
        for k, v in data.items():
            key = str(k).lower() if prefix is None else prefix + "__" + str(k).lower()
            if type(v) is not dict:
                facts.append({"title": key, "value": str(v)})
            else:
                nested = self.facts(v, key)
                facts.extend(nested)
        return facts

    def _deliver(self, record):
        data = json.loads(record.msg)
        payload = self.message(data)
        headers = {"Content-Type": "application/json"}
        self._send("POST", self.webhook_url, 202, headers=headers, json=payload)


def map_string(data, mapping):
    """Recursively map a python string dict to strings in a dictionary/list of strings.

    Example:
    >>> data = {'top': '%(top)s', 'nest1': {'middle': '%(middle)s', 'nest2': {'bottom': '%(bottom)s'}}}
    >>> mapping = {'top': 'one', 'middle': 'two', 'bottom': 'three'}
    >>> map_string(data, mapping)
    {'top': 'one', 'nest1': {'middle': 'two', 'nest2': {'bottom': 'three'}}}

    """
    if isinstance(data, dict):
        for key, value in data.items():
            data[key] = map_string(value, mapping)
        return data
    if isinstance(data, (list, set, tuple)):
        return [map_string(d, mapping) for d in data]
    if isinstance(data, (str, bytes)):
        return data % mapping
    return data


class WebhookHandler(HTTPAlertHandler):
    def __init__(
        self, url, method="POST", data=None, status_code=200, ignore=None, **kwargs
    ):
        self.url = url
        self.method = method
        self.data = data
        self.status_code = status_code
        self.ignore = ignore
        self.kwargs = kwargs
        super().__init__()

    def _prepare(self, record):
        message = self.format(record)
        if self.ignore is not None:
            if any(e in message for e in self.ignore):
                return None
        return message

    def _deliver(self, message):
        mapping = {"message": message}
        if self.data is None:
            data = mapping
        else:
            if isinstance(self.data, dict):
                # Casting logging.config.ConvertingDict to a standard dict
                data = dict(self.data)
            else:
                data = self.data
            data = map_string(deepcopy(data), mapping)

        options = dict(self.kwargs)
        payload_key = (
            "json"
            if "application/json" in options.get("headers", {}).values()
            else "data"
        )
        options[payload_key] = data
        self._send(self.method, self.url, self.status_code, **options)
