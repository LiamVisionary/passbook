# SPDX-License-Identifier: Apache-2.0
"""Live delivery of signed PassBook envelopes between Tailscale devices.

The listener can only publish a public pairing card and already sealed envelopes.
It never dispatches a broker command. An outbound subscription names the reader
and the last envelope it accepted. The next change wakes it immediately. Losing
a socket or sleeping just opens a new subscription to the latest snapshot.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import threading
import time
from pathlib import Path

import passbook_fleet as fleet
import passbook_guardsync as gs

PORT = 48763
NETWORK = ipaddress.ip_network("100.64.0.0/10")
LIMIT = 8 * 1024 * 1024
HOLD = 25
MAGIC = b"PB1 "


def network(status):
    def address(row):
        for candidate in row.get("TailscaleIPs") or []:
            try:
                if ipaddress.ip_address(candidate) in NETWORK:
                    return candidate
            except ValueError:
                continue
        return ""

    own = address(status.get("Self") or {})
    peers = {}
    for row in (status.get("Peer") or {}).values():
        ip = address(row)
        if ip and ip != own and row.get("Online") is not False and fleet._clean_host(row):
            peers[ip] = fleet._clean_host(row)
    return own, peers


def frame(data):
    return len(data).to_bytes(4, "big") + data


def read_frame(stream, maximum):
    size = stream.read(4)
    length = int.from_bytes(size, "big")
    if len(size) != 4 or length > maximum:
        raise ValueError("invalid frame")
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("incomplete frame")
    return data


def digest(envelope):
    return hashlib.sha256(envelope.encode("ascii")).digest()


class Live:
    """One service per device. No vault material is kept by the transport."""

    def __init__(self, receive):
        self.receive = receive
        self.changed = threading.Condition()
        self.card = {}
        self.outbox = {}
        self.peers = {}
        self.contacts = {}
        self.verified = {}
        self.comparisons = {}
        self.current = {}
        self.snapshots = {}
        self.checking = threading.Lock()
        self.changes = {}
        self.last_change = 0
        self.readers = set()
        self.slots = threading.BoundedSemaphore(24)
        self.listener = None
        self.error = ""

    def applied(self, fp, count):
        with self.changed:
            if fp in self.outbox:
                self.changes[fp] = {"count": count, "at": time.time()}

    def compare(self, fp):
        if fp not in self.snapshots:
            return
        here, there = self.current, self.snapshots[fp]
        common = here.keys() & there.keys()
        same = sorted(k for k in common if here[k] == there[k])
        self.comparisons[fp] = {
            "same": len(same), "matched": same,
            "different": sorted(common.difference(same)),
            "onlyHere": sorted(here.keys() - there.keys()),
            "onlyThere": sorted(there.keys() - here.keys()),
        }

    def remember(self, fp, versions):
        with self.changed:
            if fp in self.outbox:
                self.snapshots[fp] = versions
                self.compare(fp)

    def publish(self, card, envelopes, versions=None):
        with self.changed:
            if self.card != card or self.outbox != envelopes:
                self.card, self.outbox = card, envelopes
                self.verified = {fp: at for fp, at in self.verified.items() if fp in envelopes}
                if self.current != (versions or {}):
                    self.last_change = time.time()
                self.current = versions or {}
                self.changes = {fp: row for fp, row in self.changes.items() if fp in envelopes}
                self.snapshots = {fp: v for fp, v in self.snapshots.items() if fp in envelopes}
                self.comparisons.clear()
                for fp in self.snapshots:
                    self.compare(fp)
                self.changed.notify_all()

    def check_now(self):
        # A zero cursor asks even a 1.10.80 peer for its current signed snapshot.
        # Leave the normal subscriptions in place and keep the broker lock free.
        from concurrent.futures import ThreadPoolExecutor

        with self.changed:
            candidates = {}
            for ip, (_, card) in self.contacts.items():
                if ip in self.peers and card["fingerprint"] in self.outbox:
                    candidates[card["fingerprint"]] = ip

        def check(ip):
            try:
                return bool(self.subscribe(ip, bytes(32)))
            except (OSError, ValueError, TypeError, RecursionError):
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            return sum(pool.map(check, candidates.values()))

    def serve(self, conn):
        try:
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(4)
                card = self.card
                if not card:
                    return
                conn.sendall(MAGIC + frame(json.dumps(card).encode()))
                request = stream.read(51)  # 19-byte public fingerprint + 32-byte digest
                if len(request) != 51:
                    return
                fp = request[:19].decode("ascii")
                with self.changed:
                    if fp not in self.outbox:
                        return

                    def ready():
                        return self.card != card or fp not in self.outbox or digest(self.outbox[fp]) != request[19:]

                    self.changed.wait_for(ready, HOLD)
                    envelope = self.outbox.get(fp, "")
                if envelope and digest(envelope) == request[19:]:
                    envelope = ""
                conn.sendall(frame(envelope.encode("ascii")))
        except (OSError, ValueError):
            pass
        finally:
            self.slots.release()

    def listen(self, server):
        with server:
            server.settimeout(1)
            while server is self.listener:
                try:
                    conn, (ip, _) = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if ip not in self.peers or not self.card or not self.slots.acquire(False):
                    conn.close()
                    continue
                threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def subscribe(self, ip, last):
        with socket.create_connection((ip, PORT), timeout=3) as conn, conn.makefile("rb") as stream:
            if stream.read(4) != MAGIC:
                raise ValueError("not a PassBook device")
            card = gs.read_card(json.loads(read_frame(stream, 32768)))
            if not card:
                raise ValueError("invalid public card")
            with self.changed:
                self.contacts[ip] = (time.monotonic(), card)
                me = self.card.get("fingerprint")
                if not me or card["fingerprint"] not in self.outbox or me not in card["paired"]:
                    return None
            conn.sendall(me.encode("ascii") + last)
            conn.settimeout(HOLD + 8)
            data = read_frame(stream, LIMIT)
            if not data:
                return last
            envelope = data.decode("ascii")
            if not envelope.startswith(gs.ENVELOPE_PREFIX) or ip not in self.peers or not self.card:
                return None
            accepted = self.receive(envelope, card["fingerprint"])
            with self.changed:
                if card["fingerprint"] in self.outbox:
                    self.verified[card["fingerprint"]] = time.time() if accepted else 0
            if accepted:
                return digest(envelope)
            return None

    def follow(self, ip):
        last = bytes(32)
        try:
            while ip in self.peers and self.card:
                try:
                    result = self.subscribe(ip, last)
                    if result is not None:
                        time.sleep(.15)
                        last = result
                        continue
                except (OSError, ValueError, TypeError, RecursionError):
                    pass
                with self.changed:
                    # A newly paired device should find out immediately.
                    self.changed.wait(2 if ip in self.contacts else 15)
        finally:
            with self.changed:
                self.readers.discard(ip)

    def refresh(self, status):
        own, peers = network(status)
        with self.changed:
            self.peers = peers if own else {}
            self.contacts = {ip: row for ip, row in self.contacts.items() if ip in self.peers}
            if self.listener and (self.listener.fileno() < 0 or self.listener.getsockname()[0] != own):
                self.listener = None
                self.changed.notify_all()
            if own and not self.listener:
                server = socket.socket()
                try:
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    server.bind((own, PORT))
                    server.listen(16)
                except OSError:
                    server.close()
                    raise
                self.listener = server
                threading.Thread(target=self.listen, args=(server,), daemon=True).start()
            for ip in self.peers:
                if ip not in self.readers and len(self.readers) < 64:
                    self.readers.add(ip)
                    threading.Thread(target=self.follow, args=(ip,), daemon=True).start()

    def status(self):
        with self.changed:
            mine = self.card.get("fingerprint", "")
            devices = {}
            for ip, (at, card) in self.contacts.items():
                if ip not in self.peers or time.monotonic() - at > HOLD + 12 or not mine:
                    continue
                fp = card["fingerprint"]
                devices[self.peers[ip]] = {
                    "fingerprint": fp, "code": card["code"], "name": card["name"],
                    "pairedHere": fp in self.outbox, "pairedThere": mine in card["paired"],
                    "asksMe": mine in card["asks"], "self": mine == fp,
                    "comparison": self.comparisons.get(fp), "applied": self.changes.get(fp),
                    "received": self.verified.get(fp), "words": gs.pair_words(mine, fp),
                }
            return {"listening": bool(self.listener and self.card), "error": self.error,
                    "devices": devices, "changedAt": self.last_change, "trusted": self.card.get("paired", []), "paired": len(self.outbox)}


def revision(paths):
    result = []
    for path in paths:
        try:
            st = Path(path).stat()
            result.append((st.st_ino, st.st_mtime_ns, st.st_size))
        except FileNotFoundError:
            result.append(None)
    return tuple(result)


def watch(live, root, paths, unlocked, seal, stop):
    previous = None
    discovery = 0
    while not stop.wait(.4):
        try:
            if not unlocked() or fleet.company_host_mode(root) or fleet.fleet_disabled():
                live.publish({}, {})
                if live.listener:
                    live.refresh({})
                previous, discovery = None, 0
                continue
            current = revision(paths)
            if current != previous:
                seal()
                previous = current
                live.error = ""
            if time.monotonic() >= discovery:
                live.refresh(fleet._read_status())
                discovery = time.monotonic() + 30
                live.error = ""
        except Exception as exc:  # Never log values or addresses. Retry an interrupted save or network change.
            live.error = "Live sync paused (" + type(exc).__name__ + "). Retrying."
            stop.wait(4)
