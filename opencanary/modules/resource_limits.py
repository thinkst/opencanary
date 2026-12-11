from twisted.internet import reactor
from twisted.protocols.policies import ProtocolWrapper, WrappingFactory

from opencanary.config import parse_positive_number

DEFAULT_IDLE_TIMEOUT = 10
DEFAULT_MAX_CONNECTIONS = 32
DEFAULT_MAX_CONNECTION_DURATION = 60
UNLIMITED_CONNECTION_DURATION = 0

_UNSET = object()


def positive_setting(config, key, default, integer=False, allow_zero=False):
    value = config.getVal(key, default=default)
    return parse_positive_number(key, value, integer=integer, allow_zero=allow_zero)


class ResourceBoundedProtocol(ProtocolWrapper):
    def connectionMade(self):
        self._idle_call = None
        if self.factory.timeout is not None:
            self._idle_call = self.factory.reactor.callLater(
                self.factory.timeout, self._expire
            )
        self._deadline_call = None
        self._frame_call = None
        if self.factory.max_duration:
            self._deadline_call = self.factory.reactor.callLater(
                self.factory.max_duration, self._expire
            )

    def _cancel_timers(self):
        for name in ("_idle_call", "_deadline_call", "_frame_call"):
            call = getattr(self, name, None)
            if call is not None and call.active():
                call.cancel()

    def _expire(self):
        self.abortConnection()

    def abortConnection(self):
        self._cancel_timers()
        self.disconnecting = True
        # Do not wait for a client to drain queued output before releasing its FD.
        self.transport.abortConnection()

    def dataReceived(self, data):
        if self.disconnecting:
            return
        if data and self.factory.reset_timeout_on_data:
            self.reset_idle_timeout()
        super().dataReceived(data)

    def reset_idle_timeout(self):
        if self._idle_call is not None and self._idle_call.active():
            self._idle_call.reset(self.factory.timeout)

    def start_frame_timeout(self, timeout):
        if self._frame_call is None:
            self._frame_call = self.factory.reactor.callLater(timeout, self._expire)

    def cancel_frame_timeout(self):
        if self._frame_call is not None:
            self._frame_call.cancel()
            self._frame_call = None

    def connectionLost(self, reason):
        self._cancel_timers()
        super().connectionLost(reason)


class BoundedConnectionFactory(WrappingFactory):
    """Bound accepted connections, idle time and total connection lifetime."""

    def __init__(
        self,
        wrappedFactory,
        config,
        prefix,
        *,
        default_max_connections=DEFAULT_MAX_CONNECTIONS,
        default_timeout=DEFAULT_IDLE_TIMEOUT,
        default_max_duration=DEFAULT_MAX_CONNECTION_DURATION,
        reset_timeout_on_data=True,
    ):
        """Use service defaults unless config overrides them; duration 0 is unlimited."""
        super().__init__(wrappedFactory)
        self.reactor = reactor
        self.reset_timeout_on_data = reset_timeout_on_data
        self.connectionLimit = positive_setting(
            config, prefix + ".max_connections", default_max_connections, integer=True
        )
        timeout_key = prefix + ".idle_timeout"
        timeout = config.getVal(timeout_key, default=_UNSET)
        if timeout is _UNSET:
            self.timeout = (
                None
                if default_timeout is None
                else parse_positive_number(timeout_key, default_timeout)
            )
        else:
            self.timeout = parse_positive_number(timeout_key, timeout)
        self.max_duration = positive_setting(
            config, prefix + ".max_duration", default_max_duration, allow_zero=True
        )
        self.connectionCount = 0

    def buildProtocol(self, addr):
        if self.connectionCount >= self.connectionLimit:
            return None
        protocol = self.wrappedFactory.buildProtocol(addr)
        if protocol is None:
            return None
        self.connectionCount += 1
        return ResourceBoundedProtocol(self, protocol)

    def unregisterProtocol(self, protocol):
        super().unregisterProtocol(protocol)
        self.connectionCount -= 1
