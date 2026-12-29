#!/usr/bin/env python3
"""Runs a command that can reach the addresses it is given and nothing else.

    netlock.py '<json>' -- command args...

    {"allow": [{"host": "shop.com", "ports": [443, 80], "internal": false}]}

A penetration test on this worker used to be held to its target by its
instructions only. On a laptop helpers/pentest.sh closes the network with Docker;
a Railway container has no Docker and no firewall rights, but it may give a
process a network of its own (a user and a network namespace), and that is
enough. The command runs in a network that has no way out at all. The addresses
of the listed hosts are put on that network's loopback, and this process, which
stays outside, listens there and passes each connection on to the real address:

    tool -> 93.184.216.34:443 (inside) -> this process -> 93.184.216.34:443

So encryption, host names and certificates are the site's own. The machine's DNS
servers are passed on the same way, and an answer about a listed host opens the
addresses in it, so a site that moves between addresses is followed. Everything
else is "Network is unreachable".

What follows from it:
  * the worker's own API and the private network around it do not exist inside;
  * sudo and raw sockets give nothing inside, so a port scan is a connect scan;
  * only TCP is passed on, so a browser uses HTTP/2 and not HTTP/3;
  * a host is known by its addresses. Another site on the same address (behind the
    same CDN) is not told apart, as with the laptop's relay;
  * if this process ends, everything it started is stopped, a browser left in the
    background too. The command loses the network then; it never gains it.

The first version asked the kernel about every call through a seccomp filter.
Railway refuses that (EBUSY; its own container runtime most likely holds the one
place Linux has for such a filter). problem() tells whether this one works.
"""
from __future__ import annotations

import asyncio
import ctypes
import errno
import fcntl
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

CONNECT_SECONDS = 10
# How long an address has to answer before it is opened inside. A closed port must look closed there too.
PROBE_SECONDS = 3
DNS_SECONDS = 5
REFRESH_SECONDS = 10 * 60
# A site behind a load balancer answers with a few of its addresses at a time, so
# those seen lately stay open; an old one may be somebody else's by now.
ADDRESS_LIFE = 60 * 60

_PR_SET_PDEATHSIG, _PR_SET_CHILD_SUBREAPER, _PR_SET_NO_NEW_PRIVS = 1, 36, 38
_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

_libc = ctypes.CDLL(None, use_errno=True)


def _address(text: str):
    try:
        address = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _nameservers(path: str = "/etc/resolv.conf") -> list:
    try:
        with open(path) as fh:
            rows = [line.split() for line in fh]
    except OSError:
        return []
    found = [_address(row[1]) for row in rows if len(row) > 1 and row[0] == "nameserver"]
    return list(dict.fromkeys(a for a in found if a))


# ---- inside: the closed network -------------------------------------------


def _loopback_up() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        request = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, request))[1]  # SIOCGIFFLAGS
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", flags | 1))  # SIOCSIFFLAGS, IFF_UP


def _add_address(address) -> None:
    """ip address add <address> dev lo"""
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    raw = address.packed
    body = struct.pack("=BBBBI", family, len(raw) * 8, 0x02, 0, socket.if_nametoindex("lo"))  # 0x02: IFA_F_NODAD
    for kind in (2, 1):  # IFA_LOCAL, IFA_ADDRESS
        body += struct.pack("=HH", 4 + len(raw), kind) + raw
    # RTM_NEWADDR; REQUEST | ACK | EXCL | CREATE
    message = struct.pack("=IHHII", 16 + len(body), 20, 0x1 | 0x4 | 0x200 | 0x400, 1, 0) + body
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as s:
        s.bind((0, 0))
        s.send(message)
        code = -struct.unpack_from("=i", s.recv(4096), 16)[0]
    if code not in (0, errno.EEXIST):
        raise OSError(code, f"cannot take the address {address}: {os.strerror(code)}")


def _listener(address, port: int, kind: str) -> socket.socket:
    _add_address(address)
    s = socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6,
                      socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((str(address), port))
        if kind == "tcp":
            s.listen(1024)
    except OSError:
        s.close()
        raise
    return s


def _enter() -> None:
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    # The command keeps its user, so files it writes stay readable to the worker.
    for name, text in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"), ("gid_map", f"{gid} {gid} 1")):
        with open(f"/proc/self/{name}", "w") as fh:
            fh.write(text)
    _loopback_up()


def _start(command: list[str]) -> int:
    pid = os.fork()
    if pid:
        return pid
    try:
        _libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        signal.set_wakeup_fd(-1)
        for number in (*_SIGNALS, signal.SIGCHLD, signal.SIGPIPE):
            signal.signal(number, signal.SIG_DFL)
        os.execvp(command[0], command)
    except OSError as exc:
        print(f"netlock: {command[0]}: {exc.strerror}", file=sys.stderr, flush=True)
    os._exit(125)


def _inside(channel: socket.socket, command: list[str]) -> int:
    """Holds the closed network: opens listeners in it when asked, starts the
    command, and ends with the command's exit code."""
    _libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    try:
        _enter()
    except OSError as exc:
        channel.send(f"no closed network: {exc}".encode())
        return 125
    channel.send(b"ok")

    started: list[int] = []
    wake_out, wake_in = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    for number in _SIGNALS:
        signal.signal(number, lambda n, _frame: [os.kill(pid, n) for pid in started])
    signal.signal(signal.SIGCHLD, lambda *_: None)
    signal.set_wakeup_fd(wake_in, warn_on_full_buffer=False)

    poller = select.poll()
    poller.register(channel, select.POLLIN)
    poller.register(wake_out, select.POLLIN)
    while True:
        for fd, _event in poller.poll():
            if fd == wake_out:
                os.read(wake_out, 512)
                continue
            request = channel.recv(4096)
            if not request:
                return 125
            asked = json.loads(request)
            if asked == "run":
                started.append(_start(command))
                channel.send(b"ok")
                continue
            try:
                with _listener(ipaddress.ip_address(asked[0]), asked[1], asked[2]) as s:
                    socket.send_fds(channel, [b"ok"], [s.fileno()])
            except OSError as exc:
                channel.send(str(exc).encode())
        if started:
            done, status = os.waitpid(started[0], os.WNOHANG)
            if done:
                code = os.waitstatus_to_exitcode(status)
                return code if code >= 0 else 128 - code


# ---- outside: what is passed on -------------------------------------------


def _question(message: bytes) -> tuple[str, int]:
    """The name a DNS message asks about, and where its answers start."""
    at, labels = 12, []
    while size := message[at]:
        labels.append(message[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    return ".".join(labels).lower(), at + 5


def _answers(message: bytes) -> tuple[str, list]:
    """The name a DNS answer is about and the addresses in it. Raises on a message that is not one."""
    name, at = _question(message)
    found = []
    for _ in range(struct.unpack_from("!H", message, 6)[0]):
        while (size := message[at]) and size < 0xC0:
            at += 1 + size
        at += 2 if message[at] >= 0xC0 else 1
        kind, _class, _ttl, length = struct.unpack_from("!HHIH", message, at)
        at += 10
        if (kind, length) in ((1, 4), (28, 16)):
            found.append(_address(str(ipaddress.ip_address(message[at:at + length]))))
        at += length
    return name, found


class Relay:
    def __init__(self, config: dict, inside: socket.socket | None, now=time.monotonic):
        self.hosts: dict[str, list[tuple[set[int], bool]]] = {}
        for item in config.get("allow", []):
            entry = ({int(p) for p in item["ports"]}, bool(item.get("internal")))
            self.hosts.setdefault(item["host"].lower().rstrip("."), []).append(entry)
        self._inside, self._now = inside, now
        self._seen: dict[tuple, float] = {}  # (address, port) -> when a listed host last had it
        self._open: dict[tuple, asyncio.Future] = {}
        self._tasks: set[asyncio.Task] = set()

    # Which addresses

    def learn(self, host: str, addresses: list) -> list[tuple]:
        """Notes the addresses a listed host has now. Returns what must be open for it."""
        wanted = [(address, port) for ports, internal in self.hosts.get(host, [])
                  for address in addresses
                  # A name that starts pointing inside our network does not open it.
                  if address and (internal or address.is_global)
                  for port in ports]
        for key in wanted:
            self._seen[key] = self._now()
        return wanted

    def fresh(self, key: tuple) -> bool:
        seen = self._seen.get(key)
        return seen is not None and self._now() - seen < ADDRESS_LIFE

    async def refresh(self) -> None:
        async def one(host: str) -> None:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
            except OSError:
                return
            await self.open(self.learn(host, [_address(info[4][0]) for info in infos]))

        await asyncio.gather(*(one(host) for host in self.hosts))

    # Opening them inside

    def listener(self, address, port: int, kind: str) -> socket.socket:
        self._inside.send(json.dumps([str(address), port, kind]).encode())
        said, fds, _, _ = socket.recv_fds(self._inside, 4096, 1)
        if not fds:
            raise OSError(said.decode(errors="replace") or "the closed network is gone")
        s = socket.socket(fileno=fds[0])
        s.setblocking(False)
        return s

    async def open(self, keys: list[tuple]) -> None:
        await asyncio.gather(*(self._open_one(key) for key in dict.fromkeys(keys)))

    async def _open_one(self, key: tuple) -> None:
        if key in self._open:
            await asyncio.shield(self._open[key])
            return
        self._open[key] = done = asyncio.get_running_loop().create_future()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(str(key[0]), key[1]), PROBE_SECONDS)
            writer.close()
            await asyncio.start_server(lambda r, w: self._pass(key, r, w), sock=self.listener(*key, "tcp"))
        except (OSError, asyncio.TimeoutError):
            del self._open[key]  # it may answer the next time somebody asks
        finally:
            done.set_result(None)

    async def _pass(self, key: tuple, reader, writer) -> None:
        try:
            if not self.fresh(key):
                raise OSError(errno.ENETUNREACH, "no longer an address of the target")
            far_reader, far_writer = await asyncio.wait_for(asyncio.open_connection(str(key[0]), key[1]), CONNECT_SECONDS)
        except (OSError, asyncio.TimeoutError):
            writer.transport.abort()
            return
        try:
            await asyncio.gather(self._pump(reader, far_writer), self._pump(far_reader, writer))
        except OSError:
            writer.transport.abort()
            far_writer.transport.abort()
        finally:
            writer.close()
            far_writer.close()

    @staticmethod
    async def _pump(reader, writer) -> None:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()

    # Names

    async def _heard(self, answer: bytes) -> None:
        """Opens the addresses in an answer about a listed host, before the asker sees them."""
        try:
            name, addresses = _answers(answer)
        except (IndexError, struct.error, ValueError):
            return
        await self.open(self.learn(name, addresses))

    async def names(self, server) -> None:
        loop, relay = asyncio.get_running_loop(), self

        class Asked(asyncio.DatagramProtocol):
            def connection_made(self, transport) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, asker) -> None:
                relay._keep(self.answer(data, asker))

            async def answer(self, data: bytes, asker) -> None:
                with socket.socket(socket.AF_INET if server.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.setblocking(False)
                    try:
                        s.connect((str(server), 53))
                        await loop.sock_sendall(s, data)
                        said = await asyncio.wait_for(loop.sock_recv(s, 65535), DNS_SECONDS)
                    except (OSError, asyncio.TimeoutError):
                        return
                await relay._heard(said)
                self.transport.sendto(said, asker)

        async def by_tcp(reader, writer) -> None:
            far = None
            try:
                far_reader, far = await asyncio.wait_for(asyncio.open_connection(str(server), 53), DNS_SECONDS)
                while size := await reader.readexactly(2):
                    far.write(size + await reader.readexactly(int.from_bytes(size)))
                    size = await far_reader.readexactly(2)
                    said = await far_reader.readexactly(int.from_bytes(size))
                    await relay._heard(said)
                    writer.write(size + said)
                    await writer.drain()
            except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                pass
            finally:
                writer.close()
                if far:
                    far.close()

        await loop.create_datagram_endpoint(Asked, sock=self.listener(server, 53, "udp"))
        await asyncio.start_server(by_tcp, sock=self.listener(server, 53, "tcp"))

    def _keep(self, work) -> None:
        task = asyncio.get_running_loop().create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _keep_fresh(self) -> None:
        while True:
            await asyncio.sleep(REFRESH_SECONDS)
            await self.refresh()

    async def serve(self, pid: int) -> int:
        loop = asyncio.get_running_loop()
        for server in _nameservers():
            await self.names(server)
        await self.refresh()
        ended = loop.create_future()

        def look() -> None:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done and not ended.done():
                ended.set_result(os.waitstatus_to_exitcode(status))

        loop.add_signal_handler(signal.SIGCHLD, look)
        for number in _SIGNALS:
            loop.add_signal_handler(number, os.kill, pid, number)
        self._inside.send(b'"run"')
        if self._inside.recv(16) != b"ok":
            raise OSError("the closed network is gone")
        look()
        self._keep(self._keep_fresh())
        return await ended


def _stop_leftovers() -> None:
    """Stops what the command left running. Each one's own children come to us in turn."""
    while True:
        mine = []
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open(f"/proc/{name}/stat") as fh:
                    if int(fh.read().rsplit(")", 1)[1].split()[1]) == os.getpid():
                        mine.append(int(name))
            except (OSError, IndexError, ValueError):
                continue
        for pid in mine:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except OSError:
                continue
        if not mine:
            return


def run(config: dict, command: list[str]) -> int:
    # What the command leaves behind comes back to this process, to be stopped at the end.
    _libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        ours.close()
        code = 125
        try:
            code = _inside(theirs, command)
        finally:
            os._exit(code)
    theirs.close()
    try:
        said = ours.recv(4096).decode(errors="replace")
        if said != "ok":
            raise OSError(said or "the closed network did not start")
        return asyncio.run(Relay(config, ours).serve(pid))
    except OSError as exc:
        print(f"netlock: {exc}", file=sys.stderr, flush=True)
        return 125
    finally:
        _stop_leftovers()


_PROBE = """
import socket, sys
def reaches(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        return True
    except OSError:
        return False
if not reaches(int(sys.argv[1])):
    sys.exit("what is allowed does not answer inside")
if reaches(int(sys.argv[2])):
    sys.exit("what is not allowed answers inside")
"""


def problem() -> str | None:
    """Why the lock does not work on this machine, or None when it does. Tried for
    real: of two open ports of this machine, the allowed one must answer inside and the other must not."""
    if sys.platform != "linux":
        return "this is not Linux"
    with socket.create_server(("127.0.0.1", 0)) as allowed, socket.create_server(("127.0.0.1", 0)) as other:
        ports = [s.getsockname()[1] for s in (allowed, other)]
        config = {"allow": [{"host": "127.0.0.1", "ports": ports[:1], "internal": True}]}
        try:
            done = subprocess.run([*wrap(config), sys.executable, "-c", _PROBE, *map(str, ports)],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"{type(exc).__name__}: {exc}"
    return None if done.returncode == 0 else " ".join(done.stderr.split())[-500:] or f"exit {done.returncode}"


def wrap(config: dict) -> list[str]:
    """What goes before a command to run it under the lock."""
    return [sys.executable, os.path.abspath(__file__), json.dumps(config), "--"]


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        sys.exit("usage: netlock.py '<json>' -- command args...")
    sys.exit(run(json.loads(sys.argv[1]), sys.argv[3:]))
