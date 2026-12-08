# lfrp

English · [简体中文](README.zh-CN.md)

lfrp is a lightweight TCP reverse proxy that exposes a service behind NAT or a firewall through a public tunnel relay. By default, the tunnel uses AES encryption, including for packet headers.

The project began as a small fallback for frp and can be used to study how data flows through a reverse proxy. Potential improvements include dynamic encryption keys and performance work on buffer allocation and AES.

## How it works

- `lfrp_tunnel` listens on a host that both proxies can reach.
- `lfrp_server` runs near the upstream service and forwards traffic to it.
- `lfrp_client` listens for incoming connections and forwards them through the tunnel.

### Command syntax

```text
lfrp_tunnel -h <listen_address> -p <tunnel_port> -k <aes_key>
lfrp_server -th <tunnel_host> -tp <tunnel_port> -sh <upstream_host> -sp <upstream_port> -k <aes_key>
lfrp_client -h <listen_address> -th <tunnel_host> -tp <tunnel_port> -sp <local_port> -k <aes_key>
```

Use the same AES key on all three processes. In select mode, `-sn` matches the service number on `lfrp_client` and `lfrp_server`. In epoll mode, pass the same service-number range to both proxies with the `-snr` option, for example `-snr 16-31`. Use nonoverlapping ranges for different proxy pairs connected to the same relay. The epoll programs write logs named after the executable, such as `lfrp_client.txt`.

Both listeners default to `127.0.0.1`. Pass `-h` with a local IPv4 address for other hosts to reach that listener, or `-h 0.0.0.0` to listen on all IPv4 interfaces. The built-in key is for the local demo. The legacy AES format lacks an integrity tag and cryptographic peer authentication.

### Example

Suppose the relay is reachable at `203.0.113.10`, the upstream service is `10.0.0.168:3389`, and `lfrp_client` runs at `192.168.68.100`. Run each command on the corresponding host, substituting your own addresses and key.

```sh
lfrp_tunnel -h 0.0.0.0 -p 12300 -k "your-shared-key"
lfrp_server -th 203.0.113.10 -tp 12300 -sh 10.0.0.168 -sp 3389 -k "your-shared-key"
lfrp_client -h 192.168.68.100 -th 203.0.113.10 -tp 12300 -sp 12345 -k "your-shared-key"
```

Connect to `192.168.68.100:12345` to use the upstream service through the proxy.

## Architecture

### Select

![lfrp select architecture](docs/images/lfrp_select.png)

### Epoll

![lfrp epoll architecture](docs/images/lfrp_epoll.png)

## Build and run locally

For a local echo test, start `echo_server`, `lfrp_tunnel`, `lfrp_server`, and `lfrp_client` in that order with their default arguments. Run `echo_client` after the two proxies have connected to the relay.

The local echo test uses `12345` for the client listener, `6868` for the tunnel, and `10001` for the echo server in both Debug and Release.

### Windows

Open [projects/windows/lfrp.sln](projects/windows/lfrp.sln) in Visual Studio and build the x64 Debug configuration. The executables are in `build/windows/x64/Debug/bin/`. Windows uses select. You can also open a program's solution in its own directory to debug it individually. If you use an older Visual Studio release, select an installed platform toolset in the project properties, such as v142 for Visual Studio 2019.

### Linux and WSL

Use a compiler with C++17 support. Run the build from the repository root.

| I/O model | Build command | Executables |
| --- | --- | --- |
| epoll | `make -C projects/linux` | `build/linux/epoll/bin/` |
| select | `make -C projects/linux io=select` | `build/linux/select/bin/` |

Each mode stores object files under `build/linux/<mode>/obj/`, so both builds can coexist in the same checkout.

### Source layout

- `projects/` holds the Windows solutions and the [Linux Makefile](projects/linux/Makefile).
- `docs/images/` holds the architecture diagrams.
- `src/apps/` contains an entry point for each program and separate implementations by I/O model.
- `src/platform/` contains native socket operations for Windows and Linux.
- `src/io/` manages connections, packet streams, and event loops.
- `src/core/` contains the packet codec, AES, buffers, and logging.

### Follow a connection in the source

1. Follow the accepted visitor in [`client_select.cpp`](src/apps/lfrp_client/client_select.cpp) or [`client_epoll.cpp`](src/apps/lfrp_client/client_epoll.cpp). The client announces a connection ID, then reads visitor bytes into data frames.
2. Read [`packet.cpp`](src/core/protocol/packet.cpp) alongside [`packet_stream.cpp`](src/io/packet_stream.cpp) to see how a TCP stream is split back into frames and why the relay keeps encoded and decoded bytes in separate buffers.
3. Follow the service registration and pairing in [`tunnel_select.cpp`](src/apps/lfrp_tunnel/tunnel_select.cpp) or [`tunnel_epoll.cpp`](src/apps/lfrp_tunnel/tunnel_epoll.cpp). The relay forwards frames between proxy links based on the registered service number.
4. Follow `handle_tunnel_packet` in [`server_select.cpp`](src/apps/lfrp_server/server_select.cpp) or [`server_epoll.cpp`](src/apps/lfrp_server/server_epoll.cpp) to see the upstream socket open, forward payload, and close when the visitor disconnects.

## Regression tests

The packet tests cover reference packets and AES ciphertext, packet headers and padding, fragmented and coalesced input, tunnel registration and heartbeats, buffer growth and cleanup, send queues, and connection sequence numbers. The select socket tests open temporary ports to verify listener addresses and successful and refused connections. Add `--defaults` to the loopback script to test the five executables with no arguments.

On Linux or WSL, build and test both I/O models from the same checkout.

```sh
make -C projects/linux io=select all check
make -C projects/linux io=epoll all check
python3 tests/loopback.py --select build/linux/select/bin --epoll build/linux/epoll/bin --extended --restart
```

On Windows, run the unit tests with the local Visual Studio C++ toolchain and reuse the executables from the x64 Debug build for loopback testing.

```powershell
.\tests\run_unit_tests.ps1
python tests/loopback.py --select build/windows/x64/Debug/bin --extended --restart
```

`--extended` checks binary echo from 1 byte to 128 KiB, repeated transfers on one connection, fragmented sends, and recovery after an upstream disconnect on every proxy combination. For combinations using one I/O model throughout, it also tests scanner text, application data before registration, and idle connections that never register. The tunnel must close those connections while existing and new valid connections continue to echo. `--restart` checks overlapping connections and server restart on combinations using one I/O model throughout. Use `--baseline-select` or `--baseline-epoll` to test interoperability with older binaries.

## Plaintext debugging

Tunnel packets use AES by default. To inspect plaintext packets locally, set `encrypt_tunnel_packets` to `false` in [packet.cpp](src/core/protocol/packet.cpp) and rebuild `lfrp_client`, `lfrp_tunnel`, and `lfrp_server`. All three processes must use the same setting. Restore `true` and rebuild when debugging is complete.

Run plaintext unit tests with `make -C projects/linux check test_args=--plaintext` or `.\tests\run_unit_tests.ps1 -Plaintext`. Add `--plaintext` to the loopback command to use plaintext packet fixtures.
