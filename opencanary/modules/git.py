from opencanary.modules import CanaryService

from twisted.internet import reactor
from twisted.internet.protocol import Protocol
from twisted.application import internet
from twisted.protocols.policies import LimitTotalConnectionsFactory, TimeoutMixin

DEFAULT_MAX_CONNECTIONS = 32
DEFAULT_TIMEOUT = 10
MAX_PACKET_SIZE = 65520


class ProtocolError(Exception):
    pass


class GitCommandLengthMismatch(Exception):
    pass


class GitProtocol(TimeoutMixin, Protocol):
    """
    Implementation of Git-daemon up to request
    """

    def connectionMade(self):
        self._data = b""
        self._received_bytes = 0
        self.setTimeout(self.factory.timeout)

    def connectionLost(self, reason):
        self.setTimeout(None)

    def callLater(self, period, func):
        return getattr(self.factory, "reactor", reactor).callLater(period, func)

    def timeoutConnection(self):
        self._disconnect()

    def _disconnect(self):
        self.setTimeout(None)
        self._data = b""
        self.transport.loseConnection()

    def _checkDataLength(self, data):
        actual_length = len(data)
        if actual_length < 4:
            raise GitCommandLengthMismatch()

        try:
            indata_length = int(data[0:4], base=16)
            if indata_length > MAX_PACKET_SIZE:
                raise ProtocolError()
            if actual_length < indata_length:
                raise GitCommandLengthMismatch()
            elif actual_length > indata_length:
                raise ProtocolError()
        except ValueError:
            raise ProtocolError()

    def _buildResponseAndSend(self, command):
        project = command[17 : 17 + command[17:].find(b"host")]
        request = command[command.find(b"=") + 1 :]
        self._logAlert(
            project.decode(errors="replace"), request.decode(errors="replace")
        )
        pre_response = b"ERR no such repository: " + project
        response_size = f"{len(pre_response) + 4:04x}".encode()
        self.transport.write(response_size + pre_response + b"\n")

    def _logAlert(self, project, request):
        logdata = {"REPO": project[:-1], "HOST": request[:-1]}
        self.factory.log(logdata, transport=self.transport)

    def dataReceived(self, data):
        """
        Received data is unbuffered so we buffer it for telnet.
        """
        self.resetTimeout()

        self._received_bytes += len(data)
        if self._received_bytes > MAX_PACKET_SIZE:
            self._disconnect()
            return

        try:
            try:
                self._data += data

                self._checkDataLength(self._data)

                git_command = self._data[4:]
                if git_command[:15] == b"git-upload-pack":
                    self._buildResponseAndSend(git_command)
                    self._data = b""
                else:
                    raise ProtocolError()

            except GitCommandLengthMismatch:
                pass

        except ProtocolError:
            self._disconnect()
            return


class CanaryGit(LimitTotalConnectionsFactory, CanaryService):
    NAME = "git"
    protocol = GitProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config=config, logger=logger)
        self.port = config.getVal("git.port", default=9418)
        self.connectionLimit = int(
            config.getVal("git.max_connections", default=DEFAULT_MAX_CONNECTIONS)
        )
        self.timeout = float(config.getVal("git.timeout", default=DEFAULT_TIMEOUT))
        self.reactor = reactor
        self.listen_addr = config.getVal("device.listen_addr", default="")
        self.logtype = logger.LOG_GIT_CLONE_REQUEST

    def getService(self):
        return internet.TCPServer(self.port, self, interface=self.listen_addr)
