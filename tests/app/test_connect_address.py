# -*- encoding: utf-8 -*-
"""
tests.app.test_connect_address

The address policy at connect time. checkUrl and checkHost resolve a hostname to
decide whether it may be reached; hio resolves it again when it builds the
connection. A DNS-rebinding name answers the first lookup with a public address
and the second with a blocked one, so these tests drive both lookups through a
resolver whose answer changes, and check that the address hio would connect to
is refused.
"""
import socket

import pytest
from hio.core import tcp

from keri.app import httping
from keri.kering import ValidationError

METADATA = "169.254.169.254"
PUBLIC = "93.184.216.34"


def _answer(ip, port):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port or 0))]


@pytest.fixture
def rebinding(monkeypatch):
    """A resolver that answers PUBLIC to the first lookup of rebind.test and
    METADATA to every later one, as a zero-TTL rebinding name does."""
    real = socket.getaddrinfo
    calls = []

    def fake(host, port, *args, **kwa):
        if host != "rebind.test":
            return real(host, port, *args, **kwa)
        calls.append(host)
        return _answer(PUBLIC if len(calls) == 1 else METADATA, port)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return calls


class _Reached(Exception):
    """Raised by a stub to prove hio got as far as connecting."""


def _refuse_connect(*args, **kwa):
    raise AssertionError("hio was allowed to connect")


def _reached(*args, **kwa):
    raise _Reached()


# --- checkConnectAddress ----------------------------------------------------

def test_checkConnectAddress_refuses_blocked_literals():
    with pytest.raises(ValidationError):
        httping.checkConnectAddress((METADATA, 80))
    with pytest.raises(ValidationError):
        httping.checkConnectAddress(("fe80::1", 80, 0, 0))
    with pytest.raises(ValidationError):
        httping.checkConnectAddress(("10.1.2.3", 80), blockPrivate=True)


def test_checkConnectAddress_allows_public_private_and_loopback():
    httping.checkConnectAddress((PUBLIC, 443))
    httping.checkConnectAddress(("10.1.2.3", 80))
    httping.checkConnectAddress(("127.0.0.1", 5631))
    httping.checkConnectAddress(("::1", 5631, 0, 0))


def test_checkConnectAddress_refuses_a_name_it_would_have_to_resolve():
    with pytest.raises(ValidationError):
        httping.checkConnectAddress(("example.com", 80))


# --- DNS rebinding, HTTP ----------------------------------------------------

def test_rebinding_name_passes_checkUrl_but_never_connects(rebinding):
    httping.checkUrl("http://rebind.test/oobi")        # first lookup: public
    c = httping.RedirectGuardedClient(scheme="http", hostname="rebind.test", port=80)
    assert c.connector.ha[0] == METADATA               # hio's own lookup: metadata
    c.connector.serviceConnect = _refuse_connect
    c.service()
    assert c.blocked is True
    c.service()                                        # and stays refused
    assert c.connector.cs is None


def test_a_refused_request_is_answered_with_a_failure(rebinding):
    httping.checkUrl("http://rebind.test/oobi")
    c = httping.RedirectGuardedClient(scheme="http", hostname="rebind.test", port=80)
    c.connector.serviceConnect = _refuse_connect
    c.request(method="GET", path="/oobi")
    c.service()
    assert not c.requests
    assert len(c.responses) == 1
    resp = c.responses[0]
    assert resp["status"] == 502 and resp["errored"] is True
    assert "address policy" in resp["error"]
    c.request(method="GET", path="/again")              # a later request is refused too
    c.service()
    assert len(c.responses) == 2 and not c.requests


def test_an_in_flight_request_is_answered_when_its_redirect_is_refused():
    # hio's redirect queues the request on a fresh connector before connecting it.
    c = httping.RedirectGuardedClient(scheme="http", hostname="8.8.8.8", port=80)
    c.connector = tcp.Client(ha=(METADATA, 80))
    c.connector.serviceConnect = _refuse_connect
    c.latest = {"method": "GET", "path": "/moved"}
    c.waited = True
    c.connector.txbs.extend(b"GET /moved HTTP/1.1\r\n\r\n")
    c.service()
    assert c.waited is False and not c.connector.txbs
    assert [r["request"]["path"] for r in c.responses] == ["/moved"]


def test_allowed_connector_reaches_hio_connect():
    c = httping.RedirectGuardedClient(scheme="http", hostname="8.8.8.8", port=80)
    c.connector.serviceConnect = _reached
    with pytest.raises(_Reached):
        c.service()
    assert c.blocked is False


def test_a_replaced_connector_is_checked_too():
    # hio's redirect builds a fresh tcp.Client for a new host; service checks
    # whatever connector is in place, not only the first one.
    c = httping.RedirectGuardedClient(scheme="http", hostname="8.8.8.8", port=80)
    c.connector = tcp.Client(ha=(METADATA, 80))
    c.connector.serviceConnect = _refuse_connect
    c.service()
    assert c.blocked is True


# --- DNS rebinding, TCP -----------------------------------------------------

def test_rebinding_name_passes_checkHost_but_tcp_client_never_connects(rebinding):
    httping.checkHost("rebind.test", 5631)             # first lookup: public
    client = httping.AddressGuardedTcpClient(host="rebind.test", port=5631)
    assert client.ha[0] == METADATA
    assert client.accept() is False
    assert client.blocked is True
    assert client.cs is None                           # no socket was opened
    assert client.accept() is False


def test_allowed_tcp_client_attempts_its_connection():
    # Port 1 on loopback: the attempt is made and refused, which is the point.
    client = httping.AddressGuardedTcpClient(host="127.0.0.1", port=1)
    try:
        client.accept()
        assert client.blocked is False
        assert client.cs is not None
    finally:
        client.close()


@pytest.mark.parametrize("cls", ["TCPMessenger", "TCPStreamMessenger"])
def test_tcp_messenger_stops_sending_to_a_refused_witness(rebinding, cls):
    from hio.base import tyming
    from hio.core.tcp import ClientDoer
    from keri.app import agenting, habbing

    with habbing.openHab(name=f"rebind-{cls}", temp=True) as (hby, hab):
        m = getattr(agenting, cls)(hab=hab, wit="EWit", url="tcp://rebind.test:5631")
        gen = m.receiptDo(tymth=tyming.Tymist().tymen(), tock=0.0)
        next(gen)
        next(gen)                                      # builds the client, waits for msgs
        client = next(d.client for d in m.doers if isinstance(d, ClientDoer))
        assert isinstance(client, httping.AddressGuardedTcpClient)
        m.msgs.append(b"receipt")
        assert client.accept() is False and client.blocked is True
        with pytest.raises(StopIteration):
            for _ in range(5):
                next(gen)
        assert not m.sent


def test_tcp_messenger_refuses_a_url_with_no_host():
    from keri.app.agenting import TCPMessenger

    with pytest.raises(ValidationError):
        TCPMessenger(hab=None, wit="EWit", url="tcp://")
