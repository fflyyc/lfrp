# lfrp

[English](README.md) · 简体中文

lfrp 是一个轻量级 TCP 反向代理，通过公网隧道中继访问 NAT 或防火墙后的服务。隧道默认使用 AES 加密，报文头也在加密范围内。

项目最初作为 frp 的简易备用方案，也可用于学习反向代理的数据流。后续可考虑动态加密密钥，以及缓冲区分配和 AES 的性能优化。

## 跟踪一条连接

从 [select 阅读指南](docs/learning_select.zh-CN.md) 开始。先在本机跑通五个程序的回显，看看两端代理如何注册配对，再跟踪一条访客连接从 `accept()` 到转发和关闭。指南末尾的 [epoll 进阶阅读](docs/learning_select.zh-CN.md#进阶阅读-epoll) 用同一次请求对照线程交接和定时器。

## 工作方式

- `lfrp_tunnel` 在两端代理都能访问的主机上监听。
- `lfrp_server` 部署在上游服务所在的网络，将流量转发给上游服务。
- `lfrp_client` 监听本地连接，并通过隧道转发流量。

### 命令格式

```text
lfrp_tunnel -h <listen_address> -p <tunnel_port> -k <aes_key>
lfrp_server -th <tunnel_host> -tp <tunnel_port> -sh <upstream_host> -sp <upstream_port> -k <aes_key>
lfrp_client -h <listen_address> -th <tunnel_host> -tp <tunnel_port> -sp <local_port> -k <aes_key>
```

三个进程使用相同的 AES 密钥。select 模式下，`lfrp_client` 和 `lfrp_server` 通过 `-sn` 使用同一个服务号。epoll 模式下，通过 `-snr` 为两端代理指定相同的服务号范围，例如 `-snr 16-31`。接入同一个中继的不同代理对使用互不重叠的范围。epoll 程序的日志使用可执行文件名，例如 `lfrp_client.txt`。

两个监听端默认绑定 `127.0.0.1`。需要从其他主机访问时，用 `-h` 指定本机 IPv4 地址，或用 `-h 0.0.0.0` 监听所有 IPv4 接口。内置密钥用于本机演示。现有 AES 报文格式缺少完整性标签和密码学对端认证。

### 示例

假设公网中继地址为 `203.0.113.10`，上游服务地址为 `10.0.0.168:3389`，`lfrp_client` 运行在 `192.168.68.100`。在各自的主机上运行对应命令，并将示例地址和密钥换成实际值。

```sh
lfrp_tunnel -h 0.0.0.0 -p 12300 -k "your-shared-key"
lfrp_server -th 203.0.113.10 -tp 12300 -sh 10.0.0.168 -sp 3389 -k "your-shared-key"
lfrp_client -h 192.168.68.100 -th 203.0.113.10 -tp 12300 -sp 12345 -k "your-shared-key"
```

连接 `192.168.68.100:12345` 即可通过代理使用上游服务。

## 架构

### Select

![lfrp select 架构](docs/images/lfrp_select.png)

### Epoll

![lfrp epoll 架构](docs/images/lfrp_epoll.png)

## 本地编译与运行

本地回显测试依次使用默认参数启动 `echo_server`、`lfrp_tunnel`、`lfrp_server` 和 `lfrp_client`。等两端代理连接到中继后，再运行 `echo_client`。

本地回显测试中，Debug 和 Release 都使用 `12345` 作为客户端监听端口、`6868` 作为隧道端口、`10001` 作为回显服务端口。

### Windows

用 Visual Studio 打开 [projects/windows/lfrp.sln](projects/windows/lfrp.sln)，构建 x64 Debug 配置。可执行文件生成在 `build/windows/x64/Debug/bin/`，Windows 使用 select。也可以在对应程序的目录下打开单独的解决方案进行调试。如果使用较早版本的 Visual Studio，在项目属性中选用已安装的平台工具集，例如 Visual Studio 2019 的 v142。

### Linux 和 WSL

使用支持 C++17 的编译器，在仓库根目录运行构建命令。

| I/O 模型 | 构建命令 | 可执行文件目录 |
| --- | --- | --- |
| epoll | `make -C projects/linux` | `build/linux/epoll/bin/` |
| select | `make -C projects/linux io=select` | `build/linux/select/bin/` |

两种模式各自将目标文件存放在 `build/linux/<mode>/obj/`，可以在同一个工作区构建。

### 源码目录

- `projects/` 存放 Windows 解决方案和 [Linux Makefile](projects/linux/Makefile)。
- `docs/images/` 存放架构图。
- `src/apps/` 包含各个程序的入口和按 I/O 模型拆分的实现。
- `src/platform/` 提供 Windows 和 Linux 的原生 socket 操作。
- `src/io/` 管理连接、报文流和事件循环。
- `src/core/` 包含报文编解码、AES、缓冲区和日志。

## 本地回归验证

报文单测覆盖基线报文和 AES 密文、报文头和填充、分片与合包、隧道注册和心跳、缓冲区扩容与清理、发送队列和连接序列号。select 的 socket 测试使用临时端口验证监听地址、连接成功和连接被拒。回环脚本可加 `--defaults` 验证五个程序按默认参数启动。

Linux 或 WSL 可在同一个工作区编译并测试两种 I/O 模型。

```sh
make -C projects/linux io=select all check
make -C projects/linux io=epoll all check
python3 tests/loopback.py --select build/linux/select/bin --epoll build/linux/epoll/bin --extended --restart
```

Windows 可用 PowerShell 调用本机的 Visual Studio C++ 工具链运行单测，并复用 x64 Debug 构建的 EXE 运行回环测试。

```powershell
.\tests\run_unit_tests.ps1
python tests/loopback.py --select build/windows/x64/Debug/bin --extended --restart
```

`--extended` 对每种代理组合验证 1 字节至 128 KiB 的二进制回显、多次和分段传输、上游断开后的恢复。它还检查中继能否关闭一次或分两次发送扫描文本的连接，以及注册前发送业务报文的连接。同时确认已有和新建业务连接都能回显，三个代理进程都还在运行。使用同一 I/O 模型的组合还会验证空闲注册超时。`--restart` 验证同模式组合中的多连接和服务端重启。使用 `--baseline-select` 或 `--baseline-epoll` 可验证与旧版二进制的互通。

## 明文调试

隧道报文默认使用 AES。需要在本机查看明文报文时，在 [packet.cpp](src/core/protocol/packet.cpp) 将 `encrypt_tunnel_packets` 改为 `false`，重新编译 `lfrp_client`、`lfrp_tunnel` 和 `lfrp_server`。三个进程须使用相同设置。调试结束后恢复为 `true` 并重新编译。

明文构建可用 `make -C projects/linux check test_args=--plaintext` 或 `.\tests\run_unit_tests.ps1 -Plaintext` 运行单测。在回环测试命令中加 `--plaintext` 可使用明文报文样本。
