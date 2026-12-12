# SPDX-License-Identifier: GPL-2.0
"""A link-local session from bfdd: local resolved and bound on its interface."""

import re
import time

from conftest import NS_A, NS_B, sh, start_dplane_engine
from lib.netns import engine_log

PORT = 50713
CAP = "/tmp/bfd_rig_ll.txt"
SLOT0_PORT = 64512


def test_wildcard_link_local_sends_from_its_own_port(rig, binary, bfddp_client):
    sh("sudo ip -n %s addr add fe80::a/64 dev rig-a nodad" % NS_A)
    sh("sudo ip -n %s addr add fe80::b/64 dev rig-b nodad" % NS_B)
    ifindex = sh("sudo ip -n %s -o link show rig-a" % NS_A).split(":")[0]
    start_dplane_engine(binary, PORT)
    sh("sudo rm -f %s" % CAP)
    sh(
        "sudo ip netns exec %s nohup timeout 8 tcpdump -n -l -i rig-b"
        " 'udp dst port 3784' >%s 2>/dev/null &" % (NS_B, CAP),
        capture=False,
    )
    time.sleep(1)
    sh(
        "sudo ip netns exec %s env HOLD=4 python3 %s 127.0.0.1:%d :: fe80::b 9"
        " ifindex=%s ifname=rig-a" % (NS_A, bfddp_client, PORT, ifindex)
    )
    time.sleep(0.5)
    log = sh("sudo cat %s" % engine_log(NS_A), check=False)
    cap = sh("cat %s" % CAP, check=False)
    assert "could be resolved" not in log, log
    assert "Invalid argument" not in log, log
    ports = set(re.findall(r"fe80::a\.(\d+) > fe80::b\.3784", cap))
    assert ports == {str(SLOT0_PORT)}, "source ports %s\n%s" % (ports, cap)
