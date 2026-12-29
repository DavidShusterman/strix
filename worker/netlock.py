#!/usr/bin/env python3
"""Runs a command that can reach the addresses it is given and nothing else.

    netlock.py '<json>' -- command args...

    {"allow": [{"host": "shop.com", "ports": [443, 80], "internal": false}],
     "deny_loopback": [8080], "log": "/path/blocked.jsonl"}

A penetration test on this worker used to be held to its target by its
instructions only. On a laptop helpers/pentest.sh closes the network with
Docker; a Railway container has no Docker and no right to touch its own
firewall, so this does it with what any process may do to itself: a seccomp
filter. The kernel stops every connect and every addressed send of the command
and of everything it starts, and this process looks at the address and answers.

Allowed: the listed hosts on the listed ports, the machine's DNS servers on port
53, and this container's own loopback (the test browser is driven over it),
except the ports in deny_loopback (the worker's own API). Everything else gets
"Network is unreachable" and is written to the log, once per address.

What follows from the filter:
  * raw and packet sockets are refused, and sudo gives no rights inside, so a
    port scan is a plain connect scan;
  * a host is known by its addresses. Another site on the same address (behind
    the same CDN) is not told apart, as with the laptop's relay;
  * it holds an AI that wanders. It is not a jail for code written to break out:
    the address is read just before the kernel reads it again, and the command
    runs as the same user as the worker;
  * if this process dies, the command loses the network. It never gains it.

Linux 5.8 or newer on x86-64 or arm64. available() tells whether it works here.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import ipaddress
import json
import os
import platform
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

# Syscall numbers: (audit arch, socket, connect, sendto, sendmsg, sendmmsg, seccomp)
_ARCH = {
    "x86_64": (0xC000003E, 41, 42, 44, 46, 307, 317),
    "aarch64": (0xC00000B7, 198, 203, 206, 211, 269, 277),
}
_IO_URING_SETUP = 425  # the same everywhere; it can connect without a connect call
_X32_BIT = 0x40000000

_NOTIF_RECV, _NOTIF_SEND, _NOTIF_ID_VALID = 0xC0502100, 0xC0182101, 0x40082102
_CONTINUE = 1
_RET_ALLOW, _RET_NOTIFY, _RET_ERRNO = 0x7FFF0000, 0x7FC00000, 0x00050000
_MSG_FASTOPEN = 0x20000000
_PR_SET_PDEATHSIG, _PR_SET_NO_NEW_PRIVS, _PR_SET_CHILD_SUBREAPER = 1, 38, 36

BLOCKED = errno.ENETUNREACH
RESOLVE_EVERY = 30
# A site behind a load balancer answers with a few of its addresses at a time, so
# those seen lately stay allowed; an old one may be somebody else's by now.
ADDRESS_LIFE = 60 * 60
MAX_LOGGED = 200

_libc = ctypes.CDLL(None, use_errno=True)


def _filter(arch: tuple) -> bytes:
    """The BPF program: which calls are let through, refused, or asked about."""
    audit, n_socket, n_connect, n_sendto, n_sendmsg, n_sendmmsg, _ = arch
    # (code, k, jump-if-true, jump-if-false); a jump is a label of the lines below.
    ld, jeq, jge, jset, alu_and, ret = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06

    def arg(n: int) -> int:
        return 16 + 8 * n

    lines: list[tuple] = [
        (ld, 4, None, None), (jeq, audit, None, "nosys"),
        (ld, 0, None, None), (jge, _X32_BIT, "nosys", None),
        (jeq, _IO_URING_SETUP, "nosys", None),
        (jeq, n_connect, "ask", None),
        (jeq, n_sendmmsg, "sendmmsg", None), (jeq, n_sendmsg, "sendmsg", None),
        (jeq, n_sendto, "sendto", None), (jeq, n_socket, "socket", "allow"),
        # A send that opens a connection by itself (TCP fast open) is refused.
        "sendmmsg", (ld, arg(3), None, None), (jset, _MSG_FASTOPEN, "nofast", "ask"),
        "sendmsg", (ld, arg(2), None, None), (jset, _MSG_FASTOPEN, "nofast", "ask"),
        "sendto", (ld, arg(3), None, None), (jset, _MSG_FASTOPEN, "nofast", None),
        (ld, arg(4), None, None), (jeq, 0, None, "ask"),
        (ld, arg(4) + 4, None, None), (jeq, 0, "allow", "ask"),
        "socket", (ld, arg(0), None, None),
        (jeq, socket.AF_UNIX, "allow", None), (jeq, socket.AF_NETLINK, "allow", None),
        (jeq, socket.AF_INET, "kind", None), (jeq, socket.AF_INET6, "kind", "perm"),
        "kind", (ld, arg(1), None, None), (alu_and, 0xF, None, None),
        (jeq, socket.SOCK_STREAM, "allow", None), (jeq, socket.SOCK_DGRAM, "allow", "perm"),
        "allow", (ret, _RET_ALLOW, None, None),
        "ask", (ret, _RET_NOTIFY, None, None),
        "perm", (ret, _RET_ERRNO | errno.EPERM, None, None),
        "nosys", (ret, _RET_ERRNO | errno.ENOSYS, None, None),
        "nofast", (ret, _RET_ERRNO | errno.EOPNOTSUPP, None, None),
    ]
    labels, code = {}, []
    for line in lines:
        if isinstance(line, str):
            labels[line] = len(code)
        else:
            code.append(line)
    return b"".join(
        struct.pack("=HBBI", op, labels[yes] - i - 1 if yes else 0, labels[no] - i - 1 if no else 0, k)
        for i, (op, k, yes, no) in enumerate(code))


def _install() -> int:
    """Puts the filter on the calling thread. Returns the descriptor its questions arrive on."""
    arch = _ARCH.get(platform.machine())
    if not arch:
        raise OSError(errno.ENOSYS, f"no filter for {platform.machine()}")
    program = _filter(arch)
    code = ctypes.create_string_buffer(program, len(program))
    prog = struct.pack("@HP", len(program) // 8, ctypes.addressof(code))
    if _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs was refused")
    fd = _libc.syscall(ctypes.c_long(arch[6]), ctypes.c_ulong(1), ctypes.c_ulong(8), ctypes.c_char_p(prog))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "the kernel refused the filter")
    return fd


class Rules:
    def __init__(self, config: dict, resolve=socket.getaddrinfo, now=time.monotonic):
        self.allow = [(a["host"], {int(p) for p in a["ports"]}, bool(a.get("internal"))) for a in config.get("allow", [])]
        self.deny_loopback = {int(p) for p in config.get("deny_loopback", [])}
        self.dns = _nameservers()
        self._resolve, self._now = resolve, now
        self._seen: dict[tuple, float] = {}  # (address, port) -> when a listed host last had it
        self._asked = float("-inf")
        self.refresh()

    def refresh(self) -> None:
        self._asked = self._now()
        for host, ports, internal in self.allow:
            try:
                infos = self._resolve(host, None)
            except OSError:
                continue
            for info in infos:
                address = _address(info[4][0])
                # A name that starts pointing inside our network does not open it.
                if address and (internal or address.is_global):
                    for port in ports:
                        self._seen[(address, port)] = self._now()

    def _listed(self, address, port: int) -> bool:
        seen = self._seen.get((address, port))
        return seen is not None and self._now() - seen < ADDRESS_LIFE

    def allows(self, address, port: int) -> bool:
        if address.is_loopback or address.is_unspecified:  # connecting to 0.0.0.0 reaches this machine
            return port not in self.deny_loopback
        if port == 53 and address in self.dns:
            return True
        if self._now() - self._asked >= RESOLVE_EVERY:
            self.refresh()
        return self._listed(address, port)


def _address(text: str):
    try:
        address = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _nameservers(path: str = "/etc/resolv.conf") -> set:
    try:
        with open(path) as fh:
            rows = [line.split() for line in fh]
    except OSError:
        return set()
    return {a for row in rows if len(row) > 1 and row[0] == "nameserver" and (a := _address(row[1]))}


def _destination(raw: bytes):
    """(address, port) of a socket address; None when it is not an internet one."""
    if len(raw) < 2:
        return None
    family = struct.unpack_from("=H", raw)[0]
    if family == socket.AF_INET and len(raw) >= 8:
        return ipaddress.IPv4Address(raw[4:8]), struct.unpack_from("!H", raw, 2)[0]
    if family == socket.AF_INET6 and len(raw) >= 24:
        address = ipaddress.IPv6Address(raw[8:24])
        return address.ipv4_mapped or address, struct.unpack_from("!H", raw, 2)[0]
    if family in (socket.AF_INET, socket.AF_INET6):
        raise OSError(errno.EINVAL, "a cut-off address")
    return None  # a local socket, or AF_UNSPEC, which only disconnects


def _targets(pid: int, nr: int, args: tuple, arch: tuple) -> list:
    """Every internet address the stopped call would send to."""
    _, _, n_connect, n_sendto, n_sendmsg, _, _ = arch
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        def read(at: int, size: int) -> bytes:
            mem.seek(at)
            return mem.read(size)

        def name(at: int, size: int):
            return _destination(read(at, min(size & 0xFFFFFFFF, 128))) if at and size & 0xFFFFFFFF else None

        if nr == n_connect:
            found = [name(args[1], args[2])]
        elif nr == n_sendto:
            found = [name(args[4], args[5])]
        else:
            count = 1 if nr == n_sendmsg else min(args[2] & 0xFFFFFFFF, 1024)
            # struct msghdr starts with the address and its length; struct mmsghdr is 64 bytes.
            found = [name(*struct.unpack("=QI", read(args[1] + 64 * i, 12))) for i in range(count)]
    return [f for f in found if f]


class Guard:
    """Answers the kernel's questions about one command."""

    def __init__(self, fd: int, rules: Rules, log: str | None):
        self.fd, self.rules, self.log = fd, rules, log
        self.arch = _ARCH[platform.machine()]
        self._logged: set = set()

    def answer(self) -> None:
        question = bytearray(80)
        try:
            fcntl.ioctl(self.fd, _NOTIF_RECV, question)
        except OSError:  # the caller was killed meanwhile
            return
        ident, pid, _flags, nr, _arch, _ip, *args = struct.unpack("=QIIiIQ6Q", question)
        try:
            refused = [t for t in _targets(pid, nr, tuple(args), self.arch) if not self.rules.allows(*t)]
            fcntl.ioctl(self.fd, _NOTIF_ID_VALID, struct.pack("=Q", ident))  # still the same process?
        except OSError:
            refused = [None]
        reply = struct.pack("=QqiI", ident, 0, -BLOCKED, 0) if refused else struct.pack("=QqiI", ident, 0, 0, _CONTINUE)
        try:
            fcntl.ioctl(self.fd, _NOTIF_SEND, reply)
        except OSError:
            pass
        for target in refused:
            self._note(target)

    def _note(self, target) -> None:
        # Port 0 is a resolver asking which address it would use, not a visit.
        if not self.log or not target or target[1] == 0 or target in self._logged or len(self._logged) >= MAX_LOGGED:
            return
        self._logged.add(target)
        try:
            with open(self.log, "a") as fh:
                fh.write(json.dumps({"address": str(target[0]), "port": target[1]}) + "\n")
        except OSError:
            pass


def _child(command: list[str], channel: socket.socket) -> None:
    """In the forked child: filter one thread, hand its descriptor over from the other, become the command."""
    fds: list[int] = []
    ready, sent = threading.Event(), threading.Event()

    def become() -> None:
        try:
            _libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
            fds.append(_install())
            ready.set()
            sent.wait()
            os.execvp(command[0], command)
        except OSError as exc:
            print(f"netlock: {command[0]}: {exc}", file=sys.stderr, flush=True)
        os._exit(125)

    threading.Thread(target=become, daemon=True).start()
    ready.wait()
    # This thread has no filter: with one, sending would itself be a question nobody answers yet.
    socket.send_fds(channel, [b"x"], fds)
    channel.recv(1)
    sent.set()
    signal.pause()


def run(config: dict, command: list[str]) -> int:
    rules = Rules(config)
    # What the command leaves behind stays below this process, so its memory can still be read.
    _libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    ours, theirs = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        ours.close()
        _child(command, theirs)
    theirs.close()
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda n, _frame: os.kill(pid, n))
    wake_out, wake_in = os.pipe()
    os.set_blocking(wake_in, False)
    os.set_blocking(wake_out, False)
    signal.signal(signal.SIGCHLD, lambda *_: None)
    signal.set_wakeup_fd(wake_in, warn_on_full_buffer=False)

    _data, fds, _, _ = socket.recv_fds(ours, 1, 1)
    guard = Guard(fds[0], rules, config.get("log")) if fds else None
    if guard:
        ours.send(b"x")
    poller = select.poll()
    poller.register(wake_out, select.POLLIN)
    if guard:
        poller.register(guard.fd, select.POLLIN)
    while True:
        # Children first: a signal may have come before the pipe was in place.
        while True:
            try:
                done, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return 125
            if done == pid:
                code = os.waitstatus_to_exitcode(status)
                return code if code >= 0 else 128 - code
            if done == 0:
                break
        for fd, event in poller.poll(1000):
            if fd == wake_out:
                try:
                    os.read(wake_out, 512)
                except BlockingIOError:
                    pass
            elif event & select.POLLIN:
                guard.answer()
            else:
                poller.unregister(fd)


_PROBE = """
import socket, sys
def reaches(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        return True
    except OSError:
        return False
sys.exit(0 if reaches(int(sys.argv[1])) and not reaches(int(sys.argv[2])) else 1)
"""


def available() -> bool:
    """Whether the lock really works on this machine: one open port must answer inside it and one closed port must not."""
    if sys.platform != "linux" or platform.machine() not in _ARCH:
        return False
    with socket.create_server(("127.0.0.1", 0)) as open_, socket.create_server(("127.0.0.1", 0)) as closed:
        ports = [str(s.getsockname()[1]) for s in (open_, closed)]
        config = {"allow": [], "deny_loopback": [int(ports[1])]}
        try:
            return subprocess.run([*wrap(config), sys.executable, "-c", _PROBE, *ports],
                                  capture_output=True, timeout=30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False


def _in_child(step) -> str:
    """What a step gives in a process of its own: a filter stays on the process that takes it."""
    out, into = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            said = step()
        except BaseException as exc:  # noqa: BLE001 - the answer is the point
            said = f"{type(exc).__name__}: {exc}"
        os.write(into, said.encode()[:500])
        os._exit(0)
    os.close(into)
    said = os.read(out, 500).decode(errors="replace")
    os.close(out)
    status = os.waitpid(pid, 0)[1]
    return said or f"the process died (status {status})"


def _listens() -> str:
    _install()
    return "ok"


def _reads_child() -> str:
    marker = ctypes.create_string_buffer(b"lock")
    hold, release = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(release)
        os.read(hold, 1)
        os._exit(0)
    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            mem.seek(ctypes.addressof(marker))
            return "ok" if mem.read(4) == b"lock" else "read something else"
    finally:
        os.close(release)
        os.waitpid(pid, 0)


def _run(command: list[str]) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{type(exc).__name__}: {exc}"
    return "ok" if done.returncode == 0 else f"exit {done.returncode} {' '.join(done.stderr.split())[-300:]}".strip()


def _first_line(path: str, starts: str = "") -> str:
    try:
        with open(path) as fh:
            return next((line.strip() for line in fh if line.startswith(starts)), "none")
    except OSError as exc:
        return str(exc.strerror)


def diagnose() -> dict[str, str]:
    """Where the lock stops working on this machine, one step at a time, for the log.
    Every step runs in a short-lived process of its own and changes nothing."""
    return {
        "kernel": f"{platform.release()} {platform.version()} {platform.machine()}",
        "uid": str(os.getuid()),
        "own filters": f"{_first_line('/proc/self/status', 'Seccomp:')} {_first_line('/proc/self/status', 'Seccomp_filters:')}",
        "filter actions": _first_line("/proc/sys/kernel/seccomp/actions_avail"),
        "ptrace scope": _first_line("/proc/sys/kernel/yama/ptrace_scope"),
        "filter that asks": _in_child(_listens),
        "read a child's memory": _in_child(_reads_child),
        "run a command": _run([*wrap({"allow": []}), "true"]),
        # The other way to do this, should the filter never work here.
        "own network namespace": _run(["unshare", "-Urn", "true"]),
    }


def wrap(config: dict) -> list[str]:
    """What goes before a command to run it under the lock."""
    return [sys.executable, os.path.abspath(__file__), json.dumps(config), "--"]


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        sys.exit("usage: netlock.py '<json>' -- command args...")
    sys.exit(run(json.loads(sys.argv[1]), sys.argv[3:]))
