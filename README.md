# What is lfrp?
lfrp is light fast reverse proxy that allows you to expose a local server located behind a NAT or firewall to the Internet. All data stream bytes on the Internet are encrypted, even without any clear text header or fixed byte header.

# Goal
1. It's just a backup of frp, and only used when windows defender intercepts frp (I can't connect to my non-administrative office virtual machine while I'm in a boring meeting).
2. It is very simple and can be used to help students learn network data flow.

# Roadmap
   1. dynamic encrypt key.
   2. performance optimization: memory pool, switch AES library...

# Manual
1. lfrp_tunnel -p listen_port -k aes_key
2. lfrp_server -th lfrp_tunnel_ip -tp lfrp_tunnel_port -sh business_server_ip -sp business_server_port -k aes_key
3. lfrp_client -th lfrp_tunnel_ip -tp lfrp_tunnel_port -sp local_listen_port -k aes_key

# Example Usage
Compare the architecture diagram below，when: 
1. echo_server is 10.0.0.168:3389 on the company network,
2. lfrp_server is 10.0.0.100 on the company network,
3. lfrp_tunnel is 111.111.111.111 on the Internet,
4. lfrp_client is 192.168.68.100 on home LAN,
5. echo_client is 192.168.68.101 on home LAN.

The startup commands of all programs are as follows：
1. lfrp_server -th 111.111.111.111 -tp 12300 -sh 10.0.0.168 -sp 3389
2. lfrp_tunnel -p 12300
3. lfrp_client -th 111.111.111.111 -tp 12300 -sp 12345
4. the echo_client connect 192.168.68.100:12345 to use the service such as remote desktop.

# Notice
1. Windows builds use select. On Linux, `make` (or `make io=epoll`) builds epoll in `bin/`, and `make io=select` builds select in `build/linux/select/bin/`.
2. In epoll mode, service number is used for load banlance, and all lfrp_client programs or lfrp_server can't use the same service number.
3. In epoll mode, log files use the executable name, such as lfrp_client.txt.

# Architecture:
## Select mode:
![lfrp select architecture](lfrp_select.png)

## Epoll mode:
![lfrp epoll architecture](lfrp_epoll.png)

# 学习说明：
## Windows调试: 
1. 使用lfrp.sln可以直接编译出lfrp_client、lfrp_tunnel、lfrp_server、echo_server、echo_client；
2. Debug模式build后，可以直接在./x64/Debug目录下双击5个exe程序启动（无需参数），前四个没有启动顺序要求，只要最后启动echo_client即可；
3. 需要具体调试代码，可以在每个子项目下分别打开5个sln，或者只打开自己需要调试的子项目，直接Debug运行即可（无需参数）。
4. 如果没有安装VS2022，低版本VS修改project属性里的平台工具集即可，比如VS2019改成v142.

## Linux调试: 
1. cd到目录下make (在centos7需要安装c++17, 使用命令yum install centos-release-scl; yum install devtoolset-9-toolchain; scl enable devtoolset-9 bash再make，且每次重开窗口要再scl enable)；
2. 直接运行./bin目录下的5个执行程序（无需参数），前四个没有启动顺序要求，只要最后启动echo_client即可；
3. 使用 `make io=select` 构建 select 版，在 `build/linux/select/bin/` 运行对应程序。两种模式各自使用 `build/linux/<模式>/obj/`，可以在同一工作区构建。

## 源码目录

- `src/apps/` 按程序组织，每个程序有一个入口文件和按 I/O 模型选择的实现。
- `src/platform/` 提供 Windows 和 Linux 的原生 socket 操作。
- `src/io/` 管理连接、收发流和事件循环。Windows 使用 select，Linux 可选 select 或 epoll。
- `src/core/` 包含报文编解码、AES、缓冲区和日志。

## 本地回归验证

单测校验基线报文和 AES 密文、报文头和填充、分片与合包、隧道认证和心跳、缓冲区扩容与清理，以及发送队列和连接序列号。单测进程无需打开监听端口。

Linux 可在同一目录编译并运行两种模式的单测和回环测试。

```sh
make io=select all check
make io=epoll all check
python3 tests/loopback.py --select build/linux/select/bin --epoll bin --extended --restart
```

Windows 可用 PowerShell 调用本机 Visual Studio 的 C++ 工具链运行单测，并复用已构建的 EXE 运行回环。

```powershell
.\tests\run_unit_tests.ps1
python tests/loopback.py --select x64/Debug --extended --restart
```

传入 `--extended` 后，每种代理组合都会验证 1 字节至 128 KiB 的二进制回显、同一连接上的多次传输、分段发送和上游断开后的恢复。同模式组合还会向隧道端口发送扫描文本和认证前的业务包，验证隧道关闭异常连接，已有和新建业务连接仍可回显。`--restart` 验证同模式下的多连接和服务端重启。传入 `--baseline-select` 或 `--baseline-epoll` 可与旧版二进制交错验证。

## 明文调试

隧道报文默认使用 AES。需要在本机查看明文报文时，在 `src/core/protocol/packet.cpp` 将 `encrypt_tunnel_packets` 改为 `false`，重新编译并运行 `lfrp_client`、`lfrp_tunnel` 和 `lfrp_server`。三个进程须使用相同设置。调试结束后将该值恢复为 `true` 并重新编译。

明文构建可用 `make check test_args=--plaintext` 或 `.\tests\run_unit_tests.ps1 -Plaintext` 运行对应单测。在回环测试命令中加 `--plaintext` 可使用明文报文样本。
