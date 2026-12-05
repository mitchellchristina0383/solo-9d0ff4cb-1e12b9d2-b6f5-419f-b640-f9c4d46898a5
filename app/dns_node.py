"""One authoritative DNS node backed by dnslib.

The node keeps its own in-memory TXT zone.  The planner pushes desired record
sets to it over ``POST /zone``; ACME clients read them over real DNS.  The two
nodes keep *separate* state on purpose: one can lag or fail while the other
still answers.

EDNS(0)
-------
A renewal check has to read the *whole* TXT record set (several orders can
share one validation name).  Without EDNS(0) a UDP answer is limited to 512
bytes and any larger set forces a second query over TCP.  Both the planner and
this node therefore speak EDNS(0):

* When the request carries an OPT record, the node answers with the smallest
  of the client-advertised UDP payload size and its own configured upper bound
  (``--max-udp-size`` / ``EDNS_MAX_UDP_SIZE``, default 1232).  The full TXT
  set goes back in one UDP datagram whenever it fits.
* When the request carries no OPT record, the classic 512-byte limit applies.
* If the full answer does not fit the effective limit, the node sets TC and
  sends no answers; the client retries over TCP, where the size is unlimited.
* ``POST /admin/drop_large_udp`` simulates a path that black-holes extended
  UDP replies: every UDP answer larger than 512 bytes is silently dropped so
  the planner experiences an EDNS-UDP timeout and can demonstrate its
  TCP fallback / cooldown behaviour.  TCP answers are never dropped.
"""

from __future__ import annotations

import argparse
import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import uvicorn
from dnslib import EDNS0, QTYPE, RR, TXT
from dnslib.dns import DNSError, DNSRecord
from dnslib.server import BaseResolver, DNSHandler, DNSLogger, DNSServer
from fastapi import FastAPI
from pydantic import BaseModel, Field

log = logging.getLogger("dns_node")

# Classic DNS UDP payload limit when the client does not advertise EDNS(0).
CLASSIC_UDP_LIMIT = 512
# Default upper bound the node is willing to put on the wire even when a
# client advertises more.  1232 is the recommended value from RFC 6891
# (fragmentation-safe), matching what major public resolvers use.
DEFAULT_EDNS_MAX_UDP_SIZE = 1232


class ReplyDropped(DNSError):
    """Raised inside the UDP handler to simulate a black-holed large reply."""


def txt_chunks(value: str) -> List[bytes]:
    """Split a TXT value into <=255-byte chunks; readers concatenate them."""
    raw = value.encode("utf-8")
    if not raw:
        return [b""]
    return [raw[i : i + 255] for i in range(0, len(raw), 255)]


class ZoneStore:
    """TXT records for one node.

    Records stay in the authoritative zone until a push replaces or withdraws
    them; the TTL is only what we tell resolvers to cache.  Every mutation
    carries the planner's ``generation``.  A push older than the newest one
    applied *for the same name* is rejected, so a delayed old update can never
    overwrite a newer record -- while unrelated names stay independent.
    """

    def __init__(self, node: str, default_ttl: int = 60) -> None:
        self.node = node
        self.default_ttl = default_ttl
        self._lock = threading.RLock()
        self._tx: Dict[str, Dict[str, int]] = {}  # name -> {value: generation}
        self._name_gen: Dict[str, int] = {}       # name -> newest applied gen
        self.last_generation: int = -1
        self.version: int = 0

    @staticmethod
    def norm(name: str) -> str:
        n = name.strip().lower().rstrip(".")
        return n + "."

    def entries(self, name: str) -> List[Tuple[str, int]]:
        """Return ``(value, ttl)`` for a name, in stable order."""
        name = self.norm(name)
        with self._lock:
            return sorted(
                ((v, self.default_ttl) for v in self._tx.get(name, {})),
                key=lambda item: item[0],
            )

    def values(self, name: str) -> List[str]:
        return [v for v, _ in self.entries(name)]

    def snapshot(self) -> Dict[str, List[str]]:
        with self._lock:
            return {name: sorted(vals) for name, vals in self._tx.items() if vals}

    def apply(self, name: str, values: List[str], ttl: int, generation: int) -> str:
        """Make ``values`` the complete record set for ``name``.

        Returns ``"applied"``, ``"stale"`` or ``"noop"``.  Values absent from
        the incoming set are removed, which is how closed orders' tokens are
        retired without touching values other open orders still need (the
        planner sends the union of the open orders' values).
        """
        name = self.norm(name)
        with self._lock:
            newest = self._name_gen.get(name, -1)
            if generation < newest:
                log.info(
                    "node=%s REJECT stale push name=%s gen=%s < current=%s",
                    self.node,
                    name,
                    generation,
                    newest,
                )
                return "stale"
            values = sorted(set(values))
            current = self._tx.get(name, {})
            unchanged = sorted(current) == values
            if values:
                self._tx[name] = {v: generation for v in values}
            else:
                self._tx.pop(name, None)
            self._name_gen[name] = generation
            self.last_generation = max(self.last_generation, generation)
            self.version += 1
            log.info(
                "node=%s applied %s=%r ttl=%s gen=%s (changed=%s)",
                self.node,
                name,
                values,
                ttl,
                generation,
                not unchanged,
            )
            return "applied" if not unchanged else "noop"


@dataclass
class NodeHooks:
    """Mutable demo/test hooks shared by the control plane and data plane.

    ``drop_large_udp`` makes the UDP data path silently swallow every answer
    larger than the classic 512-byte limit, emulating a network that black-
    holes large EDNS UDP replies.  TCP and small UDP answers are unaffected.
    Counters make the behaviour observable through the HTTP API.
    """

    drop_large_udp: bool = False
    large_udp_dropped: int = 0
    large_udp_sent: int = 0
    tcp_answers: int = 0
    truncated_udp: int = 0


class DroppableDNSHandler(DNSHandler):
    """DNS handler that treats a ``ReplyDropped`` resolver result as silence.

    dnslib's default handler would crash on a resolver returning/raising
    anything odd; a DNSError is caught and logged through ``log_error`` which
    the quiet logger suppresses, so raising here simply leaves the client
    waiting until its socket times out -- exactly a black-holed datagram.
    """

    def get_reply(self, data):
        request = DNSRecord.parse(data)
        self.server.logger.log_request(self, request)
        resolver = self.server.resolver
        reply = resolver.resolve(request, self)
        if reply is None:
            raise ReplyDropped("large UDP reply dropped by demo hook")
        self.server.logger.log_reply(self, reply)
        if self.protocol == "udp":
            rdata = reply.pack()
            if self.udplen and len(rdata) > self.udplen:
                truncated_reply = reply.truncate()
                rdata = truncated_reply.pack()
                self.server.logger.log_truncated(self, truncated_reply)
        else:
            rdata = reply.pack()
        return rdata


class ZoneResolver(BaseResolver):
    def __init__(self, store: ZoneStore, hooks: Optional[NodeHooks] = None,
                 max_udp_size: int = DEFAULT_EDNS_MAX_UDP_SIZE) -> None:
        self.store = store
        self.hooks = hooks or NodeHooks()
        self.max_udp_size = max_udp_size

    @staticmethod
    def _edns_udp_limit(request: DNSRecord) -> Optional[int]:
        """Return the client-advertised EDNS UDP payload size, or None.

        None means the request has no OPT record, so the classic 512-byte
        limit applies.  A bogus/zero advertised size is treated like "no
        extension" rather than as permission to send 0-byte datagrams.
        """
        for ar in request.ar:
            if ar.rtype == QTYPE.OPT:
                advertised = int(ar.rclass)
                return advertised if advertised >= CLASSIC_UDP_LIMIT else None
        return None

    def _truncated_reply(self, request: DNSRecord, limit: int, edns: bool) -> DNSRecord:
        reply = request.reply()
        reply.header.aa = 1
        reply.header.tc = 1
        # Mirror the negotiated limit back in the OPT pseudo-section whenever
        # the client spoke EDNS(0) -- even if the negotiated limit itself is
        # 512.  Plain clients keep a plain truncated answer.
        if edns:
            reply.add_ar(EDNS0(udp_len=limit))
        return reply

    def resolve(self, request, handler):
        protocol = getattr(handler, "protocol", "udp")
        advertised = self._edns_udp_limit(request)
        # The node answers no larger than what *this request* allows, and
        # never larger than its own configured upper bound.
        limit = (
            min(advertised, self.max_udp_size)
            if advertised is not None
            else CLASSIC_UDP_LIMIT
        )

        reply = request.reply()
        reply.header.aa = 1
        if request.q.qtype == QTYPE.TXT:
            name = str(request.q.qname)
            for value, ttl in self.store.entries(name):
                reply.add_answer(
                    RR(request.q.qname, QTYPE.TXT, rdata=TXT(txt_chunks(value)), ttl=ttl)
                )
        if advertised is not None:
            reply.add_ar(EDNS0(udp_len=limit))

        if protocol != "udp":
            # TCP has no 512-byte ceiling and is never dropped: the whole
            # record set always comes back.
            self.hooks.tcp_answers += 1
            return reply

        packed = reply.pack()
        if len(packed) > limit:
            # The full set does not fit: signal truncation so the client
            # retries over TCP instead of silently cutting records off.
            self.hooks.truncated_udp += 1
            log.info(
                "node=%s TC: answer %s bytes > UDP limit %s (advertised=%s)",
                self.store.node,
                len(packed),
                limit,
                advertised,
            )
            return self._truncated_reply(
                request, limit, edns=advertised is not None
            )

        if len(packed) > CLASSIC_UDP_LIMIT and self.hooks.drop_large_udp:
            # Simulated black hole for extended UDP replies.  Returning None
            # makes DroppableDNSHandler stay silent; the planner's UDP recv
            # times out and it falls back to TCP.
            self.hooks.large_udp_dropped += 1
            log.warning(
                "node=%s DROP extended UDP reply (%s bytes) by demo hook",
                self.store.node,
                len(packed),
            )
            return None
        if len(packed) > CLASSIC_UDP_LIMIT:
            self.hooks.large_udp_sent += 1
        return reply


def build_dns_servers(
    resolver: ZoneResolver, address: str, port: int, logger: DNSLogger
) -> List[DNSServer]:
    """UDP + TCP listeners sharing one resolver, with drop support."""
    return [
        DNSServer(
            resolver,
            address=address,
            port=port,
            tcp=False,
            logger=logger,
            handler=DroppableDNSHandler,
        ),
        DNSServer(
            resolver,
            address=address,
            port=port,
            tcp=True,
            logger=logger,
            handler=DroppableDNSHandler,
        ),
    ]


class UpdateIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    values: List[str] = Field(default_factory=list)
    ttl: int = Field(default=60, ge=1, le=3600)
    generation: int = Field(ge=0)


class UpdateOut(BaseModel):
    node: str
    status: str
    version: int
    values: List[str]


def build_app(store: ZoneStore, hooks: Optional[NodeHooks] = None,
              max_udp_size: int = DEFAULT_EDNS_MAX_UDP_SIZE) -> FastAPI:
    hooks = hooks or NodeHooks()
    app = FastAPI(title=f"dns-node-{store.node}")
    # Demo/test hooks.  ``fail_after=-1`` disables failure injection; any
    # non-negative value means "fail every push once this many have been
    # accepted" (0 = fail the very next push).  ``delay_ms`` defers applying
    # the push, which is how we demonstrate ns1/ns2 desync and the rejection
    # of late updates.
    app.state.fail_after = -1
    app.state.push_count = 0
    app.state.delay_ms = 0
    app.state.hooks = hooks
    app.state.max_udp_size = max_udp_size

    @app.get("/health")
    def health():
        return {
            "node": store.node,
            "ok": True,
            "version": store.version,
            "last_generation": store.last_generation,
            "names": len(store.snapshot()),
            "pushing_enabled": app.state.fail_after < 0
            or app.state.push_count <= app.state.fail_after,
            "delay_ms": app.state.delay_ms,
            "edns_max_udp_size": max_udp_size,
            "drop_large_udp": hooks.drop_large_udp,
            "large_udp_sent": hooks.large_udp_sent,
            "large_udp_dropped": hooks.large_udp_dropped,
            "truncated_udp": hooks.truncated_udp,
            "tcp_answers": hooks.tcp_answers,
        }

    @app.get("/zone")
    def read_zone():
        return {
            "node": store.node,
            "version": store.version,
            "last_generation": store.last_generation,
            "zones": store.snapshot(),
        }

    @app.post("/zone", response_model=UpdateOut, responses={503: {"model": UpdateOut}})
    def update(body: UpdateIn):
        app.state.push_count += 1
        if app.state.fail_after >= 0 and app.state.push_count > app.state.fail_after:
            log.warning(
                "node=%s INJECTED FAILURE on push #%s (fail_after=%s)",
                store.node,
                app.state.push_count,
                app.state.fail_after,
            )
            from fastapi.responses import JSONResponse

            return JSONResponse(
                status_code=503,
                content=UpdateOut(
                    node=store.node,
                    status="failed",
                    version=store.version,
                    values=store.values(body.name),
                ).model_dump(),
            )

        if app.state.delay_ms > 0:
            from fastapi.responses import JSONResponse

            def apply_later() -> None:
                result = store.apply(body.name, body.values, body.ttl, body.generation)
                log.info(
                    "node=%s deferred push gen=%s -> %s",
                    store.node,
                    body.generation,
                    result,
                )

            timer = threading.Timer(app.state.delay_ms / 1000.0, apply_later)
            timer.daemon = True
            timer.start()
            log.info(
                "node=%s DEFERRED push name=%s gen=%s by %sms",
                store.node,
                body.name,
                body.generation,
                app.state.delay_ms,
            )
            return JSONResponse(
                status_code=202,
                content=UpdateOut(
                    node=store.node,
                    status="deferred",
                    version=store.version,
                    values=store.values(body.name),
                ).model_dump(),
            )

        status = store.apply(body.name, body.values, body.ttl, body.generation)
        return UpdateOut(
            node=store.node,
            status=status,
            version=store.version,
            values=store.values(body.name),
        )

    @app.post("/admin/fail")
    def set_failure(after: int = -1):
        """Inject failures after N accepted pushes; -1 disables the hook."""
        app.state.fail_after = after
        app.state.push_count = 0
        return {"node": store.node, "fail_after": app.state.fail_after}

    @app.post("/admin/delay")
    def set_delay(ms: int = 0):
        """Defer applying subsequent pushes by ``ms`` milliseconds."""
        app.state.delay_ms = max(0, ms)
        return {"node": store.node, "delay_ms": app.state.delay_ms}

    @app.post("/admin/drop_large_udp")
    def set_drop_large_udp(enabled: bool = True):
        """Black-hole UDP answers larger than 512 bytes (EDNS fallback demo).

        TCP and small UDP answers keep flowing, so the node stays reachable
        while extended-UDP replies time out.
        """
        hooks.drop_large_udp = enabled
        log.warning(
            "node=%s large-UDP drop hook %s",
            store.node,
            "ENABLED" if enabled else "disabled",
        )
        return {
            "node": store.node,
            "drop_large_udp": hooks.drop_large_udp,
            "large_udp_dropped": hooks.large_udp_dropped,
        }

    @app.post("/admin/reset")
    def reset():
        """Demo/test only: clear the zone and all demo hooks/counters."""
        with store._lock:
            store._tx.clear()
            store._name_gen.clear()
            store.last_generation = -1
            store.version = 0
        app.state.fail_after = -1
        app.state.push_count = 0
        app.state.delay_ms = 0
        hooks.drop_large_udp = False
        hooks.large_udp_dropped = 0
        hooks.large_udp_sent = 0
        hooks.tcp_answers = 0
        hooks.truncated_udp = 0
        return {"node": store.node, "ok": True}

    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", default=os.environ.get("NODE_NAME", "ns1"))
    parser.add_argument("--dns-port", type=int, default=int(os.environ.get("DNS_PORT", "53")))
    parser.add_argument("--api-port", type=int, default=int(os.environ.get("API_PORT", "8053")))
    parser.add_argument("--ttl", type=int, default=int(os.environ.get("ZONE_TTL", "60")))
    parser.add_argument(
        "--max-udp-size",
        type=int,
        default=int(os.environ.get("EDNS_MAX_UDP_SIZE", str(DEFAULT_EDNS_MAX_UDP_SIZE))),
        help="largest UDP payload this node will emit (EDNS(0) upper bound)",
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format=f"%(asctime)s node={args.node} %(levelname)s %(message)s",
    )

    store = ZoneStore(args.node, args.ttl)
    hooks = NodeHooks()
    resolver = ZoneResolver(store, hooks, max_udp_size=args.max_udp_size)
    quiet = DNSLogger(log="-request,-reply,-truncated,-error")
    servers = build_dns_servers(resolver, "0.0.0.0", args.dns_port, quiet)
    for s in servers:
        s.start_thread()

    log.info(
        "node=%s dns=:%s api=:%s edns_max_udp_size=%s",
        args.node,
        args.dns_port,
        args.api_port,
        args.max_udp_size,
    )
    uvicorn.run(
        build_app(store, hooks, args.max_udp_size),
        host="0.0.0.0",
        port=args.api_port,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
