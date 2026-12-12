# SPDX-License-Identifier: GPL-2.0
"""Who may open the bfddp connection, over TCP and a Unix socket."""

from conftest import NS_A, sh, start_dplane_engine
from lib.netns import IP_A, IP_B, engine_log

PORT = 50711
SOCK = "/tmp/bfd_rig_dp.sock"


def _connect(client, target, user):
    """'open' or 'closed', as the account user."""
    out = sh(
        "sudo ip netns exec %s sudo -u %s env HOLD=1 python3 %s %s %s %s 7"
        % (NS_A, user, client, target, IP_A, IP_B),
        check=False,
    )
    return out.strip().splitlines()[-1] if out.strip() else "error"


def test_tcp_refuses_other_accounts(rig, binary, bfddp_client):
    start_dplane_engine(binary, PORT)
    assert _connect(bfddp_client, "127.0.0.1:%d" % PORT, "root") == "open"
    assert _connect(bfddp_client, "127.0.0.1:%d" % PORT, "nobody") == "closed"
    log = sh("sudo cat %s" % engine_log(NS_A), check=False)
    assert "control connection from uid" in log, log


def test_tcp_dp_peer_admits_that_account(rig, binary, bfddp_client):
    start_dplane_engine(binary, PORT, "--dp-peer nobody")
    assert _connect(bfddp_client, "127.0.0.1:%d" % PORT, "nobody") == "open"


def test_unix_refuses_other_accounts(rig, binary, bfddp_client):
    start_dplane_engine(binary, SOCK)
    assert _connect(bfddp_client, SOCK, "root") == "open"
    # The socket is 0600, so connect() itself fails.
    assert _connect(bfddp_client, SOCK, "nobody") != "open"
