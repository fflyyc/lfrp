# Follow a TCP connection through lfrp with select

[简体中文](learning_select.zh-CN.md) · [Project README](../README.md)

Follow one echo request from `accept()` to the closing of its upstream connection. Each of the three lfrp processes has its own select loop. Read the loops in the order the request crosses them.

## 1. Run the five programs locally

On Windows, build the x64 Debug configuration in the [Visual Studio solution](../projects/windows/lfrp.sln) and open `build/windows/x64/Debug/bin/`. On Linux or WSL, run `make -C projects/linux io=select` from the repository root and open `build/linux/select/bin/`.

Start each program in a separate terminal in the order below. The demo uses the default arguments. On Windows, use `./name.exe` in PowerShell. On Linux, use `./name`.

| Order | Program | What to look for |
| --- | --- | --- |
| 1 | `echo_server` | Listens on port `10001` and echoes bytes. |
| 2 | `lfrp_tunnel` | Listens on `127.0.0.1:6868` for both proxies. |
| 3 | `lfrp_server` | Registers the server side with the relay and opens upstream sockets on demand. |
| 4 | `lfrp_client` | Registers the visitor side with the relay and listens on `127.0.0.1:12345`. |
| 5 | `echo_client` | Acts as the visitor. After both proxies connect to the relay, run it and compare the ten `send:` and `rcv:` pairs. |

The request follows this path. The reply travels back through the same four TCP connections.

```text
echo_client ──TCP── lfrp_client ──LFRP── lfrp_tunnel ──LFRP── lfrp_server ──TCP── echo_server
```

## 2. Read one iteration of the client loop

Open `main_select` in the client. Find `FD_ZERO`, the calls to `lfrp_set_fds`, and then `wait_select`. The listener goes in the read set because readiness there signals an incoming connection. Connected sockets use the read set for incoming bytes and the write set when they have pending output. The loop rebuilds both sets before it waits again because `select` changes them to report ready sockets. [Client loop](../src/apps/lfrp_client/client_select.cpp) · [Shared select helpers](../src/io/select/select_loop.cpp)

Follow `wait_select` into the small platform files if you want to compare the two calls. Linux passes the largest descriptor plus one as the first argument. Winsock ignores that argument. [Linux wrapper](../src/io/select/select_linux.cpp) · [Windows wrapper](../src/io/select/select_windows.cpp)

## 3. Find the service pair, then open one visitor connection

The relay accepts both proxy links and puts them in a pending list. In `read_pending_connections`, follow `lfrp_tunnel_recv` until the first complete registration is decoded. `packet_type_auth_server` establishes the server side of a service pair. `packet_type_auth_visitor` joins the pair for the same service number. A single pair can carry data for several visitor connections. [Relay registration and pairing](../src/apps/lfrp_tunnel/tunnel_select.cpp)

Now follow the connection from `echo_client`. At the visitor `accept()` in `lfrp_client`, watch `new_client_socket` become `socket_id`. `send_new_client_begin` queues a `packet_type_data_begin` frame. On `lfrp_server`, the `handle_tunnel_packet` branch for that frame opens a new TCP connection to `echo_server` and stores it in a map keyed by the visitor ID. Watch the upstream `sock` and the visitor `socket_id` separately. [Visitor acceptance](../src/apps/lfrp_client/client_select.cpp) · [Upstream connect](../src/apps/lfrp_server/server_select.cpp)

| Field | What it identifies |
| --- | --- |
| `service_number` | The two registered proxy links that the relay pairs. |
| `socket_id` | One visitor connection carried through a pair. The select client uses its accepted socket handle as the ID. |
| `sock` | The native socket handle used by the process holding this state. |

## 4. Follow the request bytes and the reply

1. In the client’s `read_business_sockets`, `recv` reads visitor bytes. `make_data_packet` adds a type, length, connection ID, and sequence number. `queue_wire_packet` encodes the packet for the tunnel, using AES by default, and puts it in the send queue. [Client data path](../src/apps/lfrp_client/client_select.cpp) · [Packet format](../src/core/protocol/packet.h)
2. In the relay’s `read_active_pairs`, inspect `move_send_wire_packets`. Once a complete frame is available, the relay copies its original wire bytes into the other proxy link’s queue. The service pair is enough to choose that queue. [Relay forward path](../src/apps/lfrp_tunnel/tunnel_select.cpp) · [Wire forwarding](../src/io/packet_stream.cpp)
3. The server’s `read_tunnel_socket` decodes complete frames and passes them to `handle_tunnel_packet`. The data branch looks up the upstream socket by visitor ID. `flush_select_send_queue` skips the LFRP data header on the upstream write, so the echo service receives the original payload. On the reply path, the server wraps the returned bytes with the same visitor ID, and the client uses that ID to find the original visitor socket. [Server data path](../src/apps/lfrp_server/server_select.cpp) · [Select send queue](../src/io/select/select_loop.cpp)

For a closer look at stream framing, compare `wire_buffered_length` with `buffered_length`. The first counts raw tunnel bytes, including bytes of an incomplete frame. The second counts decoded bytes ready for the application parser. One `recv` can supply part of a frame or several frames. The stream unit test steps through every split position of a two-frame stream. [Receive buffers](../src/io/socket_state.h) · [Stream parser](../src/io/packet_stream.cpp) · [Fragmentation tests](../tests/packet_stream_tests.cpp)

## 5. Follow a normal close and a rejected connection

When the visitor closes, the client’s `read_business_sockets` sees the end of the stream and queues `packet_type_data_end`. Follow that frame to the server handler, which closes the matching upstream socket and removes it from the map. In the select implementation, `close_lfrp_socket` releases the native handle, resets its sequence state, and clears its buffers. The owner then deletes the connection object where applicable. [Visitor close](../src/apps/lfrp_client/client_select.cpp) · [Upstream close](../src/apps/lfrp_server/server_select.cpp) · [Socket cleanup](../src/io/select/select_loop.cpp)

Then compare the relay’s pending-registration error path. If a peer sends unrelated scanner text to the tunnel port, the parser waits for enough bytes to check the header. It rejects the input when the bytes fail that check, and the relay removes that pending connection. The loopback test checks that the existing echo connection still works, a new one can open, and all proxy processes are still running. [Pending connection handler](../src/apps/lfrp_tunnel/tunnel_select.cpp) · [Invalid input regression](../tests/loopback.py)

Run the relevant regression from the repository root.

```powershell
python tests/loopback.py --select build/windows/x64/Debug/bin --extended --restart
```

```sh
make -C projects/linux io=select check
python3 tests/loopback.py --select build/linux/select/bin --extended --restart
```

## Advanced reading with epoll

Trace the same echo request on Linux or WSL after building with `make -C projects/linux io=epoll`. Keep the service number and visitor ID in view as you compare the dispatch and cleanup paths.

1. Start with `main_epoll`, then follow `epoll_run_et` into `epoll_read_et`. The listening socket uses level-triggered notifications. Connected sockets use edge-triggered notifications, so the receive handler reads repeatedly until the socket would block or closes. [Epoll loop and read handler](../src/io/epoll/epoll_loop.cpp) · [Event flags](../src/io/epoll/epoll_loop.h)
2. Compare `client_post_accept` and `client_trans` with the select accept path. The client assigns a virtual connection ID and queues a handoff before registering the accepted socket with epoll. In `epoll_worker`, look for the ordering between handoff and read dispatch. In the relay, `tunnel_read` uses the registration’s service number to choose the worker that will own both paired proxy links. [Epoll client](../src/apps/lfrp_client/client_epoll.cpp) · [Worker dispatch](../src/io/epoll/epoll_loop.cpp) · [Epoll relay](../src/apps/lfrp_tunnel/tunnel_epoll.cpp)
3. Follow `send_offset` in `flush_epoll_send_queue` when a write is only partly completed. Then read `tunnel_timer` and `common_timer` to see where pending registrations expire, reconnects are scheduled, and deferred native closes run. Deferred close gives queued events time to drain before the OS can reuse the same descriptor. [Send queue and timers](../src/io/epoll/epoll_loop.cpp) · [Registration timeout](../src/apps/lfrp_tunnel/tunnel_epoll.cpp)

Use both builds to compare the same cases with each proxy role running either I/O model.

```sh
python3 tests/loopback.py --select build/linux/select/bin --epoll build/linux/epoll/bin --extended --restart
```
