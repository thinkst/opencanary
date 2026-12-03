"""
Tests for choosing the iptables binary used by the portscan module (issue #539).
"""

import subprocess

import pytest

from opencanary.modules import portscan
from opencanary.modules.portscan import CanaryPortscan

LEGACY = "/usr/sbin/iptables-legacy"
DEFAULT = "/usr/sbin/iptables"


@pytest.fixture
def system(monkeypatch):
    """Fake which() and the mangle-table probe; returns the probe call log."""
    state = {"installed": {}, "working": set(), "probed": []}

    def which(name, path=None):
        return state["installed"].get(name)

    def call(cmd, stdout=None, stderr=None):
        assert cmd[0] == "sudo"
        assert cmd[2:] == ["-t", "mangle", "-n", "-L", "PREROUTING"]
        assert stdout is subprocess.DEVNULL and stderr is subprocess.DEVNULL
        state["probed"].append(cmd[1])
        return 0 if cmd[1] in state["working"] else 1

    monkeypatch.setattr(portscan.shutil, "which", which)
    monkeypatch.setattr(portscan.subprocess, "call", call)
    return state


def test_prefers_working_iptables_legacy(system):
    system["installed"] = {"iptables-legacy": LEGACY, "iptables": DEFAULT}
    system["working"] = {LEGACY, DEFAULT}
    assert CanaryPortscan.find_iptables() == LEGACY
    assert system["probed"] == [LEGACY]


def test_falls_back_when_legacy_cannot_reach_kernel(system):
    # e.g. Raspberry Pi OS Trixie: iptables-legacy installed, no ip_tables module
    system["installed"] = {"iptables-legacy": LEGACY, "iptables": DEFAULT}
    system["working"] = {DEFAULT}
    assert CanaryPortscan.find_iptables() == DEFAULT
    assert system["probed"] == [LEGACY, DEFAULT]


def test_uses_nf_tables_iptables_when_legacy_missing(system):
    system["installed"] = {"iptables": DEFAULT}
    system["working"] = {DEFAULT}
    assert CanaryPortscan.find_iptables() == DEFAULT


def test_same_binary_is_probed_once(system):
    system["installed"] = {"iptables-legacy": LEGACY, "iptables": LEGACY}
    system["working"] = set()
    with pytest.raises(Exception, match="mangle table"):
        CanaryPortscan.find_iptables()
    assert system["probed"] == [LEGACY]


def test_no_iptables_installed(system):
    with pytest.raises(Exception, match="iptables cannot be found"):
        CanaryPortscan.find_iptables()
    assert system["probed"] == []


def test_no_working_iptables(system):
    system["installed"] = {"iptables-legacy": LEGACY, "iptables": DEFAULT}
    with pytest.raises(Exception, match="none of .* can access the mangle table"):
        CanaryPortscan.find_iptables()
