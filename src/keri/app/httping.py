# -*- encoding: utf-8 -*-
"""
keri.peer.httping module

"""
import datetime
import ipaddress
import json
import socket
from dataclasses import dataclass
from urllib import parse

import falcon
from hio.base import doing
from hio.core import http, tcp
from hio.help import Hict, ogler

from ..kering import (ShortageError, ExtractionError,
                      ColdStartError, ValidationError, sniff, Colds)
from ..core import SerderKERI
from ..end import designature
from ..help import nowUTC


logger = ogler.getLogger()

CESR_CONTENT_TYPE = "application/cesr"
CESR_ATTACHMENT_HEADER = "CESR-ATTACHMENT"
CESR_DESTINATION_HEADER = "CESR-DESTINATION"

#: Maximum size in bytes of an inbound HTTP request body keripy will read from a
#: front-door route. A KERI event plus its CESR attachment set is a few KB even
#: for a large multisig or credential-chain POST; 5 MiB leaves room for hundreds
#: of events while refusing the unbounded body that exhausts memory. NOTE:
#: this is a PARTIAL mitigation. hio buffers the whole request body before falcon
#: dispatches, so this handler-level check runs after the bytes are resident; it
#: removes the json.load amplification and rejects an over-declared Content-Length
#: without parsing, but full closure of the oversize-body case requires a
#: body limit in the hio HTTP server layer.
MAX_CESR_BODY_SIZE = 5 * 1024 * 1024

#: URL schemes keripy will fetch. Anything else (file://, gopher://, ...) is an
#: fetch target, never a legitimate KERI endpoint.
ALLOWED_URL_SCHEMES = ("http", "https")

#: When True, checkUrl additionally refuses RFC-1918 / ULA private ranges
#: (10/8, 172.16/12, 192.168/16, fc00::/7). Default False: private-network
#: witnesses / OOBIs are a normal KERI deployment and a private-IP fetch carries
#: no KERI trust risk (the KEL/TEL is cryptographically verified regardless of
#: fetch origin), so blocking them is availability loss for no doctrinal gain.
#: This opt-in is DECOUPLED from the link-local / cloud-metadata block below,
#: which is unconditional: flipping this flag never re-arms metadata access.
BLOCK_PRIVATE_ADDRESSES = False


def _addressBlocked(ip, blockPrivate):
    """Return True if ip (an ipaddress object) is a destination keripy must not
    fetch.

    The truly-unroutable / infrastructure classes are blocked UNCONDITIONALLY
    with no opt-out: link-local (169.254.0.0/16 and fe80::/10, which is how the
    169.254.169.254 cloud-metadata access is reached), multicast, reserved and the
    unspecified address. Loopback is always allowed (local dev / tests). RFC-1918
    / ULA private ranges are allowed by default and only blocked when the
    blockPrivate opt-in is set — decoupled from the classes above so an operator
    can permit private OOBIs without ever re-arming metadata access.
    """
    if ip.is_loopback:  # local dev / tests use 127.0.0.1 / ::1
        return False
    # IPv4-mapped IPv6 (::ffff:169.254.169.254) already reports is_link_local via
    # ipaddress, so the metadata block below covers the mapped form too.
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if ip.is_private:  # RFC-1918 / ULA: opt-in only
        return blockPrivate
    return False


def checkUrl(url, *, blockPrivate=None):
    """Validate a URL before keripy fetches it, guarding against fetches steered by a
    malicious designated witness or an introduced OOBI.

    Enforces a scheme allow-list and refuses hosts that resolve to a link-local
    (169.254.169.254 cloud metadata), multicast, reserved or unspecified address
    unconditionally. RFC-1918 / ULA private ranges are allowed by default and
    refused only when blockPrivate (or the module BLOCK_PRIVATE_ADDRESSES flag)
    is set. Loopback is allowed. Literal-IP metadata/private targets are caught
    directly; a hostname is resolved and each resolved address is checked, so
    decimal/hex/octal-encoded and IPv4-mapped metadata forms are caught via the
    resolver. A hostname that cannot be resolved is passed through (the fetch
    fails on its own).

    Parameters:
        url (str): the URL about to be fetched.
        blockPrivate (bool|None): opt-in to also block private ranges; None uses
            the module default BLOCK_PRIVATE_ADDRESSES.

    Returns:
        the urlparse result on success.

    Raises:
        kering.ValidationError: if the scheme is not allowed or the host is a
            blocked destination.
    """
    if blockPrivate is None:
        blockPrivate = BLOCK_PRIVATE_ADDRESSES

    purl = parse.urlparse(url)
    if purl.scheme not in ALLOWED_URL_SCHEMES:
        raise ValidationError(f"Invalid URL scheme {purl.scheme!r}; only "
                              f"{ALLOWED_URL_SCHEMES} are fetched. url={url!r}")
    if not purl.hostname:
        raise ValidationError(f"URL {url!r} has no host.")

    checkHost(purl.hostname, purl.port, blockPrivate=blockPrivate, url=url)
    return purl


_Digits = {8: set("01234567"), 10: set("0123456789"),
           16: set("0123456789abcdefABCDEF")}


def _legacyIPv4(host):
    """Return the IPv4Address an inet_aton-style host spells, or None.

    inet_aton accepts one to four dot-separated parts, each decimal, 0x-prefixed
    hex or 0-prefixed octal, with the last part filling the remaining bytes:
    2852039166, 0xA9FEA9FE and 0251.0376.0251.0376 all spell 169.254.169.254.
    glibc's resolver expands these and Windows' does not, so without this the
    address policy blocked them on Linux and passed them as unresolvable hostnames
    on Windows. Parsing them here makes the verdict the same on every platform.

    Parameters:
        host (str): hostname that ipaddress.ip_address has already refused.

    Returns:
        ipaddress.IPv4Address | None: the address, or None if host is not one of
            these forms.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        if part[:2] in ("0x", "0X"):
            digits, base = part[2:], 16
        elif len(part) > 1 and part[0] == "0":
            digits, base = part[1:], 8
        else:
            digits, base = part, 10
        if not digits or not set(digits) <= _Digits[base]:  # int() would take "_", "+"
            return None
        values.append(int(digits, base))
    last = values.pop()
    if any(v > 0xFF for v in values) or last >= 1 << (8 * (4 - len(values))):
        return None
    value = last
    for i, v in enumerate(values):
        value |= v << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def checkHost(host, port=None, *, blockPrivate=None, url=None):
    """The address half of the address policy, with no opinion about scheme.

    Kept separate from :func:`checkUrl` because the policy is about where a
    connection lands, not about which protocol carries it. checkUrl owns the
    http/https allow-list and calls this; a transport that is not HTTP — the TCP
    witness messengers in app.agenting — calls this directly, after its own
    scheme check. Before the split there was no way to reuse the address policy
    without also asserting the URL was fetchable over HTTP, so the TCP paths
    enforced nothing and the witness chose which of the two keripy used.

    Parameters:
        host (str): hostname or literal IP the connection will be made to.
        port (int|None): port, used only to steer address resolution.
        blockPrivate (bool|None): opt-in to also block private ranges; None uses
            the module default BLOCK_PRIVATE_ADDRESSES.
        url (str|None): the full URL, quoted in the error when there is one.

    Raises:
        kering.ValidationError: if the host is a blocked destination.
    """
    if blockPrivate is None:
        blockPrivate = BLOCK_PRIVATE_ADDRESSES

    where = f" url={url!r}" if url is not None else ""

    if not host:  # tcp:// or an empty netloc: nothing to check, nothing to reach
        raise ValidationError(f"No host to connect to; refusing (address policy).{where}")

    try:  # literal IP address?
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = _legacyIPv4(host)  # or one spelled in inet_aton's other forms

    if ip is not None:
        if _addressBlocked(ip, blockPrivate):
            raise ValidationError(f"Host {host} is a blocked non-public "
                                  f"address; refusing to connect (address policy).{where}")
        return

    # a hostname (which may be a decimal/hex/octal-encoded IP): block if it
    # resolves to a blocked address; if it cannot be resolved, let the connection
    # itself fail rather than false-positive here.
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        infos = []
    for info in infos:
        try:
            rip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if _addressBlocked(rip, blockPrivate):
            raise ValidationError(f"Host {host} resolves to blocked "
                                  f"non-public address {rip}; refusing to connect "
                                  f"(address policy).{where}")


def checkConnectAddress(ha, *, blockPrivate=None):
    """The address policy, applied to the address a socket is about to connect to.

    checkHost resolves a hostname to decide whether it may be reached, and hio then
    resolves the same name again, separately, when it builds the connection
    (coring.normalizeHost in tcp.Client and in http.Client, and again on each
    redirect). A name whose DNS answer changes between those lookups (DNS
    rebinding) passes the check with a public address and connects to a blocked
    one. hio's tcp.Client.accept hands .ha straight to socket.connect_ex, and by
    then .ha holds the literal address hio resolved, so checking that literal
    checks the address the connection actually uses, with no lookup in between.

    Parameters:
        ha (tuple): a hio connector's .ha, (host, port) or the 4-tuple IPv6 form.
        blockPrivate (bool|None): as for checkHost.

    Raises:
        kering.ValidationError: if the host in ha is a blocked address, or is not
            an IP literal, since connect_ex would then resolve it once more.
    """
    if blockPrivate is None:
        blockPrivate = BLOCK_PRIVATE_ADDRESSES
    host = ha[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValidationError(f"Connect address {host!r} is not an IP literal, so it "
                              f"cannot be checked before connecting (address policy).")
    if _addressBlocked(ip, blockPrivate):
        raise ValidationError(f"Connect address {host} is a blocked non-public "
                              f"address; refusing to connect (address policy).")


class AddressGuardedTcpClient(tcp.Client):
    """hio TCP client that applies the address policy to the address it connects to.

    checkHost before construction catches an ordinary blocked host early, where the
    caller sees it. This catches the one checkHost cannot: a name that resolved to
    an allowed address for the check and to a blocked one when hio resolved it
    again (see checkConnectAddress). A refused connection behaves like an
    unreachable host: accept keeps returning False, and .blocked is True.
    """

    def __init__(self, *args, blockPrivate=None, **kwa):
        self._blockPrivate = blockPrivate
        self.blocked = False
        super(AddressGuardedTcpClient, self).__init__(*args, **kwa)

    def accept(self):
        """Check the connect address, then delegate to hio's accept."""
        if self.blocked:
            return False
        try:
            checkConnectAddress(self.ha, blockPrivate=self._blockPrivate)
        except ValidationError as e:
            self.blocked = True
            logger.error(f"refusing to connect to {self.hostname!r}: {e}")
            if self.cs:
                self.close()
            return False
        return super(AddressGuardedTcpClient, self).accept()


#: Default maximum number of HTTP redirects keripy will follow. redirectable=False
#: (a zero budget) breaks endpoints behind an http->https ingress (k8s 301/308);
#: a small budget with per-hop revalidation keeps those working without letting a
#: peer redirect keripy into a blocked range.
MAX_REDIRECTS = 3


class RedirectGuardedClient(http.clienting.Client):
    """hio HTTP Client that follows a bounded number of redirects and re-runs the
    address policy (checkUrl) on each redirect target before following it.

    hio's Client redirects unconditionally when redirectable is True; setting it
    False (a zero budget) breaks endpoints behind an http->https ingress. This
    subclass allows redirects but caps them at maxRedirects and refuses any hop
    whose resolved target fails checkUrl, so a peer cannot use a 3xx to redirect
    keripy into 169.254.169.254 or another blocked range. A refused/over-budget redirect surfaces the 3xx as the terminal
    response instead of being followed, so nothing crashes and the caller simply
    sees a non-2xx result.
    """

    def __init__(self, *args, maxRedirects=MAX_REDIRECTS, blockPrivate=None, **kwa):
        self.maxRedirects = maxRedirects
        self._blockPrivate = blockPrivate
        self.blocked = False
        self._refusal = None
        kwa.setdefault("redirectable", True)
        super(RedirectGuardedClient, self).__init__(*args, **kwa)

    def _redirectPermitted(self):
        """Return True if the pending redirect (self.redirects[-1]) may be
        followed: within the redirect budget AND its resolved target passes the
        address policy. A relative/self redirect stays on the already-validated host,
        so it re-validates trivially."""
        if not self.redirects:
            return True
        if len(self.redirects) > self.maxRedirects:
            logger.error(f"refusing redirect: exceeds budget of {self.maxRedirects}")
            return False

        latest = self.redirects[-1]
        headers = latest.get("headers") or {}
        location = headers.get("location")
        if not location:
            return True

        req = latest.get("request") or {}
        scheme = req.get("scheme") or getattr(self.requester, "scheme", "http")
        host = req.get("host") or getattr(self.requester, "hostname", "")
        port = req.get("port") or getattr(self.requester, "port", None)
        base = f"{scheme}://{host}:{port}{req.get('path') or '/'}"
        target = parse.urljoin(base, location)
        try:
            checkUrl(target, blockPrivate=self._blockPrivate)
        except ValidationError as e:
            logger.error(f"refusing redirect to {location!r}: {e}")
            return False
        return True

    def redirect(self):
        """Revalidate and budget-check before delegating to hio's redirect."""
        if self.redirects and not self._redirectPermitted():
            # Surface the 3xx as the terminal response rather than following it.
            resp = self.redirects.pop()
            if self.redirects:
                resp["redirects"] = list(self.redirects)
            self.redirects = []
            self.responses.append(resp)
            self.waited = False
            if self.respondent is not None:
                self.respondent.redirectant = False
                self.respondent.redirected = False
            return
        return super(RedirectGuardedClient, self).redirect()

    def service(self):
        """Check the connector's address before hio connects it.

        hio connects lazily, from service, to the address it resolved itself when
        the connector was built; a redirect builds a new connector the same way.
        Checking connector.ha here, whenever the connector is not yet connected,
        covers the first connection, a reconnect and every redirect hop, and
        closes the gap a DNS-rebinding name opens between checkUrl's lookup and
        hio's (see checkConnectAddress). Nothing is sent to a refused address, and
        .blocked is True. Each request it held is answered with a refusal
        response (see _refuse), so a caller waiting on .responses sees a failure
        rather than waiting forever, and Clienter can prune the client.
        """
        if not self.connector.connected:
            if not self.blocked:
                try:
                    checkConnectAddress(self.connector.ha, blockPrivate=self._blockPrivate)
                except ValidationError as e:
                    self.blocked = True
                    self._refusal = str(e)
                    logger.error(f"refusing to connect to {self.connector.hostname!r}: {e}")
                    if self.connector.cs:
                        self.connector.close()
                    self.connector.txbs.clear()
            if self.blocked:
                self._refuse()
                return
        return super(RedirectGuardedClient, self).service()

    def _refuse(self):
        """Answer every request this blocked client holds with a refusal.

        The response has hio's shape, with errored True and status 502, the code a
        proxy gives when it will not reach the upstream. No server sent it. Callers
        that test for 2xx, or for 200 to 399, treat it as a failure.
        """
        pending = []
        if self.waited and self.latest is not None:  # sent to the connector, unanswered
            pending.append(self.latest)
            self.waited = False
        while self.requests:
            pending.append(self.requests.popleft())
        for request in pending:
            self.responses.append(dict(version=None,
                                       status=502,
                                       reason="Refused by address policy",
                                       headers=Hict(),
                                       body=bytearray(),
                                       data=None,
                                       request=request,
                                       errored=True,
                                       error=self._refusal))


class SignatureValidationComponent(object):
    """ Validate SKWA signatures """

    def __init__(self, hby, pre):
        self.hby = hby
        self.pre = pre

    def process_request(self, req, resp):
        """ Process request to ensure has a valid signature from controller

        Parameters:
            req: Http request object
            resp: Http response object

        """
        sig = req.headers.get("SIGNATURE")
        # Bound the body before parsing it.
        raw = readBoundedBody(req)
        ked = json.loads(raw)
        ser = json.dumps(ked).encode("utf-8")
        if not self.validate(sig=sig, ser=ser):
            resp.complete = True
            resp.status = falcon.HTTP_401
            return

    def validate(self, sig, ser):
        signages = designature(sig)
        markers = signages[0].markers

        if self.pre not in self.hby.kevers:
            return False

        verfers = self.hby.kevers[self.pre].verfers
        for idx, verfer in enumerate(verfers):
            key = str(idx)
            if key not in markers:
                return False
            siger = markers[key]
            siger.verfer = verfer

            if not verfer.verify(siger.raw, ser):
                return False

        return True


def enforceMaxBody(req, limit=MAX_CESR_BODY_SIZE):
    """Reject a declared Content-Length over ``limit`` with 413 before the body is
    read at all. PARTIAL: hio has already buffered the body by the time a falcon
    handler runs, so this cannot fully close the oversize-body case (that
    needs an hio server-layer limit); it removes parse amplification and refuses
    an honestly-declared over-cap request without copying it.

    Parameters:
        req (falcon.Request): inbound request.
        limit (int): maximum allowed body size in bytes.
    """
    clen = req.content_length
    if clen is not None and clen > limit:
        raise falcon.HTTPError(falcon.HTTP_413,
                               title="Request body too large",
                               description=f"Request body of {clen} bytes exceeds "
                                           f"the maximum allowed size of {limit} bytes.")


def readBoundedBody(req, limit=MAX_CESR_BODY_SIZE):
    """Reject an over-cap declared Content-Length, then read at most ``limit`` bytes
    (+1 to detect overflow) so an undeclared / chunked body is bounded on read
    too. Returns the raw body bytes. Raises falcon HTTP 413 if over the cap.

    Parameters:
        req (falcon.Request): inbound request.
        limit (int): maximum allowed body size in bytes.
    """
    enforceMaxBody(req, limit)
    raw = req.bounded_stream.read(limit + 1)
    if len(raw) > limit:
        raise falcon.HTTPError(falcon.HTTP_413,
                               title="Request body too large",
                               description=f"Request body exceeds the maximum "
                                           f"allowed size of {limit} bytes.")
    return raw


#: Maximum size in bytes of an HTTP response body keripy will copy/parse from a
#: (possibly malicious designated) peer. Like the request cap this is a PARTIAL
#: mitigation: hio's client buffers the whole response before this runs, so it
#: does NOT close the client-side OOM — that needs an hio streaming
#: response cap. It removes the copy/parse amplification and never raises into a
#: caller's doer.
MAX_RESPONSE_SIZE = 32 * 1024 * 1024


def boundedResponseBody(rep):
    """Return the response body as bytes if within MAX_RESPONSE_SIZE, else None.

    NEVER raises into the caller (the prior implementation raised ValidationError
    into the Receiptor.receipt/get generators with no handler, crashing the
    Doist). hio has already buffered the response,
    so this only bounds what keripy copies and hands to the parser; over-cap it
    logs and returns None so the caller drops the response instead of parsing an
    unbounded body. The response itself is bounded by hio's streaming cap.

    Parameters:
        rep: hio HTTP response object exposing ``.body`` and optionally
            ``.headers``.

    Returns:
        bytes | None: the body, or None if it exceeds the cap.
    """
    headers = getattr(rep, "headers", None) or {}
    clen = headers.get("Content-Length") if hasattr(headers, "get") else None
    if clen is not None:
        try:
            if int(clen) > MAX_RESPONSE_SIZE:
                logger.error(f"dropping over-cap response: Content-Length {clen} "
                             f"exceeds {MAX_RESPONSE_SIZE} bytes")
                return None
        except (TypeError, ValueError):
            pass  # unparseable header, fall through to the body-length check

    body = getattr(rep, "body", None) or b""
    if len(body) > MAX_RESPONSE_SIZE:
        logger.error(f"dropping over-cap response body of {len(body)} bytes "
                     f"(exceeds {MAX_RESPONSE_SIZE})")
        return None
    return bytes(body)


@dataclass
class CesrRequest:
    payload: dict
    attachments: str


def parseCesrHttpRequest(req):
    """
    Parse Falcon HTTP request and create a CESR message from the body of the request and the two
    CESR HTTP headers (Date, Attachment).

    Parameters
        req (falcon.Request) http request object in CESR format:

    """
    if req.content_type != CESR_CONTENT_TYPE:
        raise falcon.HTTPError(falcon.HTTP_NOT_ACCEPTABLE,
                               title="Content type error",
                               description="Unacceptable content type.")

    # Bound the body before parsing: rejects an over-cap declared Content-Length
    # with 413 and removes the json.load amplification.
    raw = readBoundedBody(req)
    try:
        data = json.loads(raw)
    except ValueError:
        raise falcon.HTTPError(falcon.HTTP_400,
                               title="Malformed JSON",
                               description="Could not decode the request body. The "
                                           "JSON was incorrect.")

    if CESR_ATTACHMENT_HEADER not in req.headers:
        raise falcon.HTTPError(falcon.HTTP_PRECONDITION_FAILED,
                               title="Attachment error",
                               description="Missing required attachment header.")
    attachment = req.headers[CESR_ATTACHMENT_HEADER]

    cr = CesrRequest(
        payload=data,
        attachments=attachment)

    return cr


def createCESRRequest(msg, client, dest, path=None):
    """
    Turns a KERI message into a CESR http request against the provided hio http Client

    Parameters
       msg:  KERI message parsable as Serder.raw
       dest (str): qb64 identifier prefix of destination controller
       client: hio http Client that will send the message as a CESR request
       path (str): path to post to

    """
    path = path if path is not None else "/"

    try:
        serder = SerderKERI(raw=msg)
    except ShortageError as ex:  # need more bytes
        raise ExtractionError("unable to extract a valid message to send as HTTP")
    else:  # extracted successfully
        del msg[:serder.size]  # strip off event from front of ims

    attachments = bytearray(msg)
    body = serder.raw

    headers = Hict([
        ("Content-Type", CESR_CONTENT_TYPE),
        ("Content-Length", len(body)),
        ("connection", "close"),
        (CESR_ATTACHMENT_HEADER, attachments),
        (CESR_DESTINATION_HEADER, dest)
    ])

    client.request(
        method="POST",
        path=path,
        headers=headers,
        body=body
    )


def streamCESRRequests(client, ims, dest, path=None, headers=None):
    """
    Turns a stream of KERI messages into CESR http requests against the provided hio http Client

    Parameters
       client (Client): hio http Client that will send the message as a CESR request
       ims (bytearray):  stream of KERI messages parsable as Serder.raw
       dest (str): qb64 identifier prefix of destination controller
       path (str): path to post to

    Returns
       int: Number of individual requests posted

    """
    path = path if path is not None else "/"
    path = parse.urljoin(client.requester.path, path)

    cold = sniff(ims)  # check for spurious counters at front of stream
    if cold in (Colds.txt, Colds.bny):  # not message error out to flush stream
        # replace with pipelining here once CESR message format supported.
        raise ColdStartError("Expecting message counter tritet={}"
                                    "".format(cold))

    # Otherwise its a message cold start
    cnt = 0
    while ims:  # extract and deserialize message from ims
        try:
            serder = SerderKERI(raw=ims)
        except ShortageError as ex:  # need more bytes
            raise ExtractionError("unable to extract a valid message to send as HTTP")
        else:  # extracted successfully
            del ims[:serder.size]  # strip off event from front of ims

        attachment = bytearray()
        while ims and ims[0] != 0x7b:  # not new message so process attachments, must support CBOR and MsgPack
            attachment.append(ims[0])
            del ims[:1]

        body = serder.raw

        headers = headers if headers is not None else Hict()
        heads = (Hict([
            ("Content-Type", CESR_CONTENT_TYPE),
            ("Content-Length", len(body)),
            (CESR_ATTACHMENT_HEADER, attachment),
            (CESR_DESTINATION_HEADER, dest)
        ]))
        heads.update(headers)

        client.request(
            method="POST",
            path=path,
            headers=heads,
            body=body
        )
        cnt += 1

    return cnt


class Clienter(doing.DoDoer):
    """
    Clienter is a DoDoer that manages hio HTTP clients using a ClientDoer for each HTTP request.
    It executes HTTP requests using a HIO HTTP Client run by a ClientDoer. Once a request has
    received a response then the corresponding Doer is removed from this Clienter.

    Doers:
        - clientDo: Periodically checks for stale clients and removes them if they have not received a response
          within the specified timeout period.
    """

    TimeoutClient = 300  # seconds to wait for response before removing client, default is 5 minutes

    def __init__(self):
        """Initialize clienter with an empty list of client tuples.

        Attributes:
            clients (list[tuple]): Active client tuples, each containing a
                ``ClientDoer`` instance, an hio HTTP ``Client`` instance,
                and a ``datetime`` timestamp.
            doers (list): Doers managed by this Clienter, initialized with clientDo.
        """
        self.clients = []
        doers = [doing.doify(self.clientDo)]
        super(Clienter, self).__init__(doers=doers)

    def request(self, method, url, body=None, headers=None):
        """
        Perform an HTTP request using a hio http Client and ClientDoer and returns the Client.

        Parameters:
            method (str): HTTP method to use (e.g., "GET", "POST")
            url (str): URL to send the request to
            body (str or bytes, optional): Body of the request, defaults to None
            headers (dict, optional): Headers to include in the request, defaults to None

        Returns:
            http.clienting.Client: The hio HTTP Client used for the request, or None if an error occurs.
        """
        try:  # address policy: scheme allow-list + block non-public hosts
            purl = checkUrl(url)
        except ValidationError as e:
            logger.error(f"refusing to fetch blocked url={url!r}: {e}")
            return None

        try:
            client = RedirectGuardedClient(scheme=purl.scheme,
                                           hostname=purl.hostname,
                                           port=purl.port,
                                           portOptional=True)
        except Exception as e:
            print(f"error establishing client connection={e}")
            return None

        if hasattr(body, "encode"):
            body = body.encode("utf-8")

        client.request(
            method=method,
            path=f"{purl.path}?{purl.query}",
            qargs=None,
            headers=headers,
            body=body
        )

        clientDoer = http.clienting.ClientDoer(client=client)
        self.extend([clientDoer])
        self.clients.append((client, clientDoer, nowUTC()))

        return client

    def remove(self, client):
        """
        Find a client tuple by hio HTTP Client and remove it and its Doer from the Clienter.

        Parameters:
            client (http.clienting.Client): The hio HTTP Client to remove from the Clienter.
        """
        doers = [(c, d, dt) for (c, d, dt) in self.clients if c == client]
        if len(doers) == 0:
            return

        tup = doers[0]
        self.clients.remove(doers[0])
        (_, doer, _) = tup
        super(Clienter, self).remove([doer])

    def clientDo(self, tymth, tock=0.0, **kwa):
        """ Periodically prune stale clients

        Process existing clients and prune any that have receieved a response longer than timeout

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        """
        self.wind(tymth)
        self.tock = tock
        yield self.tock

        while True:
            toRemove = []
            for (client, doer, dt) in self.clients:
                if client.responses:
                    now = nowUTC()
                    if (now - dt) > datetime.timedelta(seconds=self.TimeoutClient):
                        toRemove.append(client)

                yield self.tock

            for client in toRemove:
                self.remove(client)

            yield self.tock
