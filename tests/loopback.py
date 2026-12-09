"""Exercise already built lfrp binaries over the local TCP loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from itertools import product
import os
from pathlib import Path
import re
from select import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
import tempfile
from threading import Event, Thread
import time


@dataclass(frozen=True)
class Build:
    directory: Path
    mode: str

    def executable(self, role):
        suffix = '.exe' if os.name == 'nt' else ''
        return self.directory / (role + suffix)

    def routes(self):
        return ['-snr' if self.mode == 'epoll' else '-sn', '1']


def reserve_ports():
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(3)]
        for listener in listeners:
            listener.bind(('127.0.0.1', 0))
        return [str(listener.getsockname()[1]) for listener in listeners]


def exchange(endpoint, payload, timeout=3):
    with socket.create_connection(endpoint, timeout=timeout) as connection:
        exchange_on_connection(connection, payload)


def exchange_on_connection(connection, payload):
    connection.sendall(payload)
    expect_reply(connection, payload)


def expect_reply(connection, payload):
    reply = bytearray()
    while len(reply) < len(payload):
        chunk = connection.recv(len(payload) - len(reply))
        if not chunk:
            raise ConnectionError('peer closed during echo')
        reply.extend(chunk)
    if reply != payload:
        raise AssertionError(f'echo differs from the {len(payload)} sent bytes')


def wait_for_echo(endpoint, processes):
    deadline = time.monotonic() + 20
    while True:
        try:
            exchange(endpoint, b'lfrp loopback\0\x80\xff', timeout=1)
            return
        except OSError:
            if time.monotonic() >= deadline or any(process.poll() is not None for process in processes):
                raise
            time.sleep(0.25)


def verify_echo_client(build, workdir):
    if build.mode == 'epoll':
        log = (workdir / 'echo_client.txt').read_text(errors='replace')
        counters = re.search(r'with (\d+) correct in (\d+) test count', log)
        if not counters or counters[1] != counters[2] or int(counters[2]) == 0:
            raise AssertionError(f'epoll echo_client counts: {counters and counters.groups()}')
        return f'{counters[1]}/{counters[2]}'
    output = (workdir / 'echo_client.out').read_bytes()
    sent = re.findall(rb'^send:(.*)$', output, re.M)
    received = re.findall(rb'^rcv:(.*)$', output, re.M)
    if len(sent) != 10 or len(received) != 10:
        raise AssertionError(f'select echo_client sent {len(sent)}, received {len(received)}')
    matched = sum(a == b for a, b in zip(sent, received))
    if matched != 10:
        raise AssertionError(f'select echo_client matched {matched}/10')
    return f'{matched}/10'


class EchoHandler(BaseRequestHandler):
    def handle(self):
        if self.server.reject_connections.is_set():
            return
        with suppress(ConnectionResetError):
            while chunk := self.request.recv(4096):
                self.request.sendall(chunk)


class EchoUpstream(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, address):
        self.reject_connections = Event()
        super().__init__(address, EchoHandler)


def verify_transfers(endpoint):
    sizes = (1, 15, 16, 17, 255, 256, 257, 10239, 10240, 10241, 131072)
    with socket.create_connection(endpoint, timeout=8) as connection:
        for index, size in enumerate(sizes):
            payload = bytes((offset + index) % 256 for offset in range(size))
            exchange_on_connection(connection, payload)

        chunks = (b'\x00', bytes(range(256)), b'\xff\x00\xfe' * 173)
        for chunk in chunks:
            connection.sendall(chunk)
        expect_reply(connection, b''.join(chunks))


def verify_upstream_recovery(endpoint, upstream, processes):
    upstream.reject_connections.set()
    try:
        with socket.create_connection(endpoint, timeout=8) as connection:
            with suppress(ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                connection.sendall(b'upstream closes this connection')
                if connection.recv(1):
                    raise AssertionError('closed upstream unexpectedly echoed data')
    finally:
        upstream.reject_connections.clear()
    wait_for_echo(endpoint, processes)


def verify_tunnel_rejects_invalid_input(tunnel_endpoint, proxy_endpoint, plaintext, check_idle):
    # Valid DataEnd from packet_golden.cpp, using the same local test key.
    unauthenticated_data_end = bytes.fromhex(
        'effeeffee7030000140000002a00000007000000' if plaintext else
        '3726c767b202c0839472ee4ae7c2164c9040ed1bb18790190ae8f22c8db7ee74'
    )
    scanner_text = b'Cookie: mstshash = Administr\r\n'
    samples = (
        ('scanner text', (scanner_text,)),
        ('split scanner text', (scanner_text[:8], scanner_text[8:])),
        ('DataEnd before registration', (unauthenticated_data_end,)),
    )
    # epoll delays native socket close for up to one timer tick beyond its five-second grace period.
    with ExitStack() as stack:
        active = stack.enter_context(socket.create_connection(proxy_endpoint, timeout=8))
        exchange_on_connection(active, b'active route before invalid tunnel input')
        pending = []
        idle = stack.enter_context(socket.create_connection(tunnel_endpoint, timeout=20)) if check_idle else None
        for name, chunks in samples:
            connection = stack.enter_context(socket.create_connection(tunnel_endpoint, timeout=8))
            connection.sendall(chunks[0])
            if len(chunks) == 2:
                # Eight bytes are too few for either wire format's base header.
                # Check that the relay can wait for the rest without closing early.
                if select([connection], [], [], 0.15)[0]:
                    raise AssertionError(f'{name}: tunnel responded before the header was complete')
                connection.sendall(chunks[1])
            pending.append((name, connection))
        # A TCP peer may connect and send nothing. The registration deadline
        # still applies, and the established tunnel must remain usable.
        if idle is not None:
            pending.append(('idle before registration', idle))
        for name, connection in pending:
            try:
                if connection.recv(1):
                    raise AssertionError(f'{name}: tunnel returned unexpected data')
            except (ConnectionResetError, ConnectionAbortedError):
                pass
            except TimeoutError as error:
                raise AssertionError(f'{name}: tunnel did not close the connection') from error

        exchange_on_connection(active, b'active route after invalid tunnel input')
    exchange(proxy_endpoint, b'fresh route after invalid tunnel input')


def run_case(label, client, tunnel, server, echo, builtin=False, exercise_lifecycle=False,
             extended=False, plaintext=False, defaults=False):
    if defaults:
        echo_port, tunnel_port, proxy_port = '10001', '6868', '12345'
        # The no-argument case uses fixed ports. Avoid accidentally talking to
        # processes someone else is already running on the local machine.
        with ExitStack() as ports:
            for port in (echo_port, tunnel_port, proxy_port):
                probe = ports.enter_context(socket.socket())
                probe.bind(('127.0.0.1', int(port)))
    else:
        echo_port, tunnel_port, proxy_port = reserve_ports()
    key = 'lfrp-local-test!'
    host = '127.0.0.1'
    server_args = ['-th', host, '-tp', tunnel_port, '-sh', host, '-sp', echo_port,
                   '-k', key, *server.routes()]
    setup = [
        (tunnel, 'lfrp_tunnel', ['-p', tunnel_port, '-k', key]),
        (server, 'lfrp_server', server_args),
        (client, 'lfrp_client', ['-th', host, '-tp', tunnel_port, '-sp', proxy_port,
                                 '-k', key, *client.routes()]),
    ]
    endpoint = (host, int(proxy_port))
    with tempfile.TemporaryDirectory(prefix='lfrp-loopback-') as temporary, ExitStack() as stack:
        workdir = Path(temporary)
        processes = []

        def start(build, role, options):
            output = stack.enter_context((workdir / (role + '.out')).open('wb'))
            if defaults:
                options = []
            running = subprocess.Popen([str(build.executable(role)), *options], cwd=workdir,
                                       stdout=output, stderr=subprocess.STDOUT,
                                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            processes.append((role, running))
            return running

        try:
            if exercise_lifecycle or extended:
                upstream = stack.enter_context(EchoUpstream((host, int(echo_port))))
                Thread(target=upstream.serve_forever, daemon=True).start()
                stack.callback(upstream.shutdown)
            else:
                start(echo, 'echo_server', ['-p', echo_port])
                time.sleep(0.15)
            for build, role, options in setup:
                start(build, role, options)
                time.sleep(0.15)
            wait_for_echo(endpoint, [process for _, process in processes])
            exchange(endpoint, b'fresh connection after close\0\xfe')

            if extended:
                verify_transfers(endpoint)
                verify_upstream_recovery(endpoint, upstream, [process for _, process in processes])
                check_idle = client == tunnel == server
                verify_tunnel_rejects_invalid_input((host, int(tunnel_port)), endpoint, plaintext, check_idle)
                for role, process in processes:
                    if (status := process.poll()) is not None:
                        raise AssertionError(f'{role} exited after invalid tunnel input: {status}')
                suffix = ', including idle registration' if check_idle else ''
                print(f'PASS {label}: invalid input rejected and routes survived{suffix}', flush=True)

            if exercise_lifecycle:
                with ExitStack() as connections:
                    active = []
                    for offset in range(4):
                        connection = connections.enter_context(socket.create_connection(endpoint, timeout=8))
                        exchange_on_connection(connection, b'open route ' + bytes([offset]))
                        active.append((connection, bytes(range(offset, offset + 128))))
                    if client.mode == 'epoll':
                        with ThreadPoolExecutor(max_workers=len(active)) as pool:
                            tasks = [pool.submit(exchange_on_connection, *route) for route in active]
                            for task in tasks:
                                task.result()
                    else:
                        # The select baseline can time out when several routes write together.
                        for connection, payload in active:
                            exchange_on_connection(connection, payload)
                _, previous = processes.pop(1)
                previous.kill()
                previous.wait(timeout=5)
                start(server, 'lfrp_server', server_args)
                wait_for_echo(endpoint, [process for _, process in processes])

            details = ''
            if builtin:
                result = start(echo, 'echo_client', ['-h', host, '-p', proxy_port]).wait(timeout=45)
                if result != 0:
                    raise AssertionError(f'echo_client exit status {result}')
                details = f', echo_client {verify_echo_client(echo, workdir)}'
            print(f'PASS {label}{details}', flush=True)
        except Exception:
            for role, process in processes:
                output = (workdir / (role + '.out')).read_bytes()[-600:]
                print(f'{label} {role}: status={process.poll()}, tail={output!r}', flush=True)
                log_path = workdir / (role + '.txt')
                if log_path.exists():
                    log = log_path.read_text(errors='replace')[-1400:]
                    print(f'{label} {role} log:\n{log}', flush=True)
            raise
        finally:
            for _, process in reversed(processes):
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--select', type=Path, required=True, help='select executable directory')
    parser.add_argument('--epoll', type=Path, help='epoll executable directory')
    parser.add_argument('--baseline-select', type=Path, help='baseline select executable directory')
    parser.add_argument('--baseline-epoll', type=Path, help='baseline epoll executable directory')
    parser.add_argument('--restart', action='store_true', help='restart the server on same-mode routes')
    parser.add_argument('--extended', action='store_true', help='check binary transfers, upstream recovery, and invalid tunnel input on every route')
    parser.add_argument('--plaintext', action='store_true', help='use plaintext fixtures for a plaintext build')
    parser.add_argument('--defaults', action='store_true', help='also run all five programs without arguments')
    args = parser.parse_args()
    selected = Build(args.select.resolve(), 'select')
    builds = [selected]
    if args.epoll:
        builds.append(Build(args.epoll.resolve(), 'epoll'))
    if args.defaults:
        for build in builds:
            run_case(f'{build.mode} default arguments', build, build, build, build, builtin=True, defaults=True)

    for client, tunnel, server in product(builds, repeat=3):
        label = '/'.join(build.mode for build in (client, tunnel, server))
        same = client == tunnel == server
        run_case(label, client, tunnel, server, client if same else selected, builtin=same)
        if args.extended:
            run_case(f'{label} binary transfers and upstream recovery', client, tunnel, server, selected,
                     extended=True, plaintext=args.plaintext)
        if same and args.restart:
            run_case(f'{label} overlapping connections and restart', client, tunnel, server, client,
                     exercise_lifecycle=True)

    baselines = {'select': args.baseline_select, 'epoll': args.baseline_epoll}
    for current in builds:
        baseline = baselines[current.mode]
        if baseline:
            older = Build(baseline.resolve(), current.mode)
            for roles in product((older, current), repeat=3):
                if roles[0] == roles[1] == roles[2]:
                    continue
                label = '/'.join('old' if build == older else 'new' for build in roles)
                run_case(f'{current.mode} {label}', *roles, selected)


if __name__ == '__main__':
    main()
