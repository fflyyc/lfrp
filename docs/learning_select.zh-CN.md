# 用 select 跟踪一条 TCP 转发连接

[English](learning_select.md) · [项目 README](../README.zh-CN.md)

用一次回显请求，从 `accept()` 跟到上游连接关闭。三个 lfrp 进程各自运行一个 select 循环，可以按请求经过它们的顺序来读。

## 1. 在本机跑通回显

Windows 用 [Visual Studio 解决方案](../projects/windows/lfrp.sln) 构建 x64 Debug，进入 `build/windows/x64/Debug/bin/`。Linux 或 WSL 在仓库根目录执行 `make -C projects/linux io=select`，再进入 `build/linux/select/bin/`。

按下表顺序在不同终端启动五个程序，全部使用默认参数。PowerShell 中用 `./程序名.exe`，Linux 中用 `./程序名`。

| 顺序 | 程序 | 观察点 |
| --- | --- | --- |
| 1 | `echo_server` | 监听 `10001` 端口，原样回送收到的字节。 |
| 2 | `lfrp_tunnel` | 在 `127.0.0.1:6868` 接收两端代理的连接。 |
| 3 | `lfrp_server` | 向中继注册服务端，有访客连接时才连接上游。 |
| 4 | `lfrp_client` | 向中继注册访客端，在 `127.0.0.1:12345` 等待访客。 |
| 5 | `echo_client` | 作为访客。等两端代理连上中继后启动，核对十组 `send:` 和 `rcv:`。 |

请求按下图向右走，回包沿原来的四条 TCP 连接向左返回。

```text
echo_client ──TCP── lfrp_client ──LFRP── lfrp_tunnel ──LFRP── lfrp_server ──TCP── echo_server
```

## 2. 先读客户端的一轮事件循环

打开客户端的 `main_select`，按顺序找到 `FD_ZERO`、`lfrp_set_fds` 和 `wait_select`。监听 socket 加入读集合，表示有连接可以接收。已连接的 socket 通过读集合等数据，有待发送的数据时也加入写集合。`select` 会把传入的集合改成就绪结果，因此下一轮要重新组装集合。 [客户端循环](../src/apps/lfrp_client/client_select.cpp) · [select 公共实现](../src/io/select/select_loop.cpp)

想对照 Windows 和 Linux 时，可以跳到两个平台的 `wait_select`。Linux 把最大描述符加一作为第一个参数，Winsock 忽略这个参数。 [Linux 封装](../src/io/select/select_linux.cpp) · [Windows 封装](../src/io/select/select_windows.cpp)

## 3. 先配对隧道，再建立一条访客连接

中继接收两端代理的 TCP 连接后，先把它们放进待注册列表。读 `read_pending_connections` 中的 `lfrp_tunnel_recv`，看第一条完整注册报文是怎么读出来的。`packet_type_auth_server` 建立服务端的配对记录，`packet_type_auth_visitor` 按相同服务号加入这一对连接。同一对隧道可以转发多个访客的流量。 [中继注册与配对](../src/apps/lfrp_tunnel/tunnel_select.cpp)

接着启动 `echo_client`。在 `lfrp_client` 的 `accept()` 处看 `new_client_socket` 如何成为 `socket_id`。`send_new_client_begin` 将 `packet_type_data_begin` 放入隧道发送队列。`lfrp_server` 在 `handle_tunnel_packet` 的对应分支连接 `echo_server`，再以访客的 `socket_id` 为键保存上游连接。在调试器里同时看上游连接的 `sock` 和 `socket_id`，就能分清本地句柄和跨隧道的连接标识。 [接收访客连接](../src/apps/lfrp_client/client_select.cpp) · [建立上游连接](../src/apps/lfrp_server/server_select.cpp)

| 字段 | 用来找到什么 |
| --- | --- |
| `service_number` | 中继上互相配对的两个代理连接。 |
| `socket_id` | 这一对隧道内的某条访客连接。select 客户端用 `accept()` 返回的句柄来分配这个 ID。 |
| `sock` | 当前进程直接操作的 socket 句柄。 |

## 4. 跟踪请求和回包

1. 客户端在 `read_business_sockets` 中读取访客字节。`make_data_packet` 加入类型、长度、连接 ID 和序列号。`queue_wire_packet` 将报文编码后放入待发送队列，默认使用 AES。 [客户端数据路径](../src/apps/lfrp_client/client_select.cpp) · [报文格式](../src/core/protocol/packet.h)
2. 中继在 `read_active_pairs` 中调用 `move_send_wire_packets`。读到完整报文后，按服务配对把原样的线上字节放入另一端的发送队列。 [中继转发路径](../src/apps/lfrp_tunnel/tunnel_select.cpp) · [线上字节转发](../src/io/packet_stream.cpp)
3. 服务端在 `read_tunnel_socket` 中解码完整报文，由 `handle_tunnel_packet` 按访客 ID 找到对应的上游 socket。`flush_select_send_queue` 跳过 LFRP 数据报文头，`echo_server` 因此收到原始负载。回包沿反方向走，服务端把上游回复封包时带回同一个访客 ID，客户端据此找到原来的 socket。 [服务端数据路径](../src/apps/lfrp_server/server_select.cpp) · [select 发送队列](../src/io/select/select_loop.cpp)

调试分片时可以对照两个长度。`wire_buffered_length` 表示尚留在接收缓冲区内的原始隧道字节，可能只有半个报文。`buffered_length` 表示已经解码、等待业务处理的字节。一次 `recv` 可能只读到半帧，也可能读到多帧。单测把两帧连在一起，在每个位置切开，检查解析结果。 [两套接收缓冲](../src/io/socket_state.h) · [流式解析](../src/io/packet_stream.cpp) · [分片和合包单测](../tests/packet_stream_tests.cpp)

## 5. 对照正常关闭和异常连接

访客关闭连接后，客户端的 `read_business_sockets` 读到流结束，把 `packet_type_data_end` 放入隧道发送队列。跟到服务端对应的处理分支，可以看到它关闭匹配的上游 socket 并删除映射。select 的 `close_lfrp_socket` 负责关闭底层句柄、移除序列号状态和清空缓冲，连接对象由持有它的代码释放。 [访客关闭](../src/apps/lfrp_client/client_select.cpp) · [上游关闭](../src/apps/lfrp_server/server_select.cpp) · [socket 清理](../src/io/select/select_loop.cpp)

再看中继的待注册错误路径。端口扫描器误发文本时，解析器先等到足够的字节检查报文头。检查失败后，中继关闭并移除这条待注册连接。回环测试会确认原有连接仍能回显、新连接也能正常建立，以及三个代理进程都还在运行。 [待注册连接的处理](../src/apps/lfrp_tunnel/tunnel_select.cpp) · [异常输入回归](../tests/loopback.py)

从仓库根目录运行回归。Windows 使用此前构建的 x64 Debug 版。

```powershell
python tests/loopback.py --select build/windows/x64/Debug/bin --extended --restart
```

```sh
make -C projects/linux io=select check
python3 tests/loopback.py --select build/linux/select/bin --extended --restart
```

## 进阶阅读 epoll

在 Linux 或 WSL 用 `make -C projects/linux io=epoll` 构建，再沿同一次回显对照事件调度、线程交接和连接清理。对照时继续用服务号和访客 ID 来跟踪连接。

1. 从 `main_epoll` 跟到 `epoll_run_et`，再读 `epoll_read_et`。监听 socket 用水平触发，已连接的 socket 用边沿触发。接收路径因此会连续读取，直到底层提示再读会阻塞，或连接关闭。 [epoll 循环与读处理](../src/io/epoll/epoll_loop.cpp) · [事件标志](../src/io/epoll/epoll_loop.h)
2. 对照客户端的 `client_post_accept`、`client_trans` 和 select 的接收流程。epoll 客户端分配虚拟连接 ID，在把 socket 注册到 epoll 前先提交线程交接事件。在 `epoll_worker` 中观察处理交接和处理读取的先后顺序。中继的 `tunnel_read` 拿到服务号后，会把配对的两个连接交给同一个工作线程。 [epoll 客户端](../src/apps/lfrp_client/client_epoll.cpp) · [工作线程调度](../src/io/epoll/epoll_loop.cpp) · [epoll 中继](../src/apps/lfrp_tunnel/tunnel_epoll.cpp)
3. 在 `flush_epoll_send_queue` 中跟踪 `send_offset`，看部分写入后的剩余字节如何接着发。再读 `tunnel_timer` 和 `common_timer`，找出注册超时、重连和延迟关闭分别在哪里处理。延迟关闭给已排队的事件留出处理时间，降低描述符被立刻复用的影响。 [发送队列与定时器](../src/io/epoll/epoll_loop.cpp) · [注册超时处理](../src/apps/lfrp_tunnel/tunnel_epoll.cpp)

构建好两个版本后，可以让客户端、中继和服务端分别切换 I/O 模型，交错验证同一套用例。

```sh
python3 tests/loopback.py --select build/linux/select/bin --epoll build/linux/epoll/bin --extended --restart
```
