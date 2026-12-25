from unittest.mock import MagicMock

import pytest
from twisted.conch.ssh import transport
from twisted.internet.testing import StringTransport

from opencanary.modules.ssh import HoneyPotTransport


def client_hello(version):
    """The version line and KEXINIT packet of a client, as separate chunks."""
    client = transport.SSHClientTransport()
    client.ourVersionString = version
    client.makeConnection(StringTransport())
    version_line, kexinit = client.transport.value().split(b"\r\n", 1)
    return version_line + b"\r\n", kexinit


@pytest.fixture
def server():
    server = HoneyPotTransport()
    server.factory = MagicMock()
    server.supportedPublicKeys = [b"ssh-rsa"]
    wire = StringTransport()
    wire.sessionno = 1
    server.makeConnection(wire)
    wire.clear()
    return server


@pytest.mark.parametrize("version", [b"SSH-2.0-OpenSSH_9.9", b"SSH-2.0-libssh_0.11.1"])
def test_version_and_kexinit_in_one_read(server, version):
    version_line, kexinit = client_hello(version)
    # Offered by OpenSSH too, so "libssh" shows up whatever the client is
    assert b"curve25519-sha256@libssh.org" in kexinit

    server.dataReceived(version_line + kexinit)

    assert server.otherVersionString == version
    assert server.transport.value().count(b"ext-info-s") == 1
    assert not server.transport.disconnecting


def test_libssh_client_gets_kexinit_before_sending_its_own(server):
    version_line, kexinit = client_hello(b"SSH-2.0-libssh_0.11.1")

    server.dataReceived(version_line)
    assert server.transport.value().count(b"ext-info-s") == 1

    server.dataReceived(kexinit)
    assert server.transport.value().count(b"ext-info-s") == 1
