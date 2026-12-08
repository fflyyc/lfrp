#include "io/socket_connect.h"
#include "core/logging.h"

constexpr int lfrp_default_backlog = 10240;

int pre_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    // Create and configure the socket before connect can make it ready. The epoll
    // callers use this step to publish their connection state before watching it.
    connecting_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connecting_socket == invalid_socket)
    {
        return -2;
    }

    if (set_socket_timeout(connecting_socket, SO_SNDTIMEO) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt SendTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, socket_timeout_seconds);
    }
    if (set_socket_timeout(connecting_socket, SO_RCVTIMEO) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt RecvTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, socket_timeout_seconds);
    }

    // Enable TCP_NODELAY to avoid delaying small packets.
    int enable = 1;
    if (setsockopt(connecting_socket, IPPROTO_TCP, TCP_NODELAY, (char*)&enable, sizeof(enable)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt TCP_NODELAY error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port);
    }

    return 0;
}
int process_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    sockaddr_in addr_srv{};
    addr_srv.sin_addr.s_addr = inet_addr(ip_address);
    addr_srv.sin_family = AF_INET;
    addr_srv.sin_port = htons(port);

    // Leave the result and native error available to the caller immediately.
    // The select backend waits for completion in its caller. Epoll registers for readiness.
    const int result = set_socket_blocking(connecting_socket, false);
    if (result != socket_no_error)
        return result;
    return connect(connecting_socket, reinterpret_cast<sockaddr*>(&addr_srv), sizeof(addr_srv));
}

int listen_socket(socket_handle& listening_socket, const char* ip_address, int port)
{
    sockaddr_in client_service{};
    listening_socket = invalid_socket;

    client_service.sin_family = AF_INET;
    // The bind address determines which interfaces accept connections. Loopback
    // stays local, while 0.0.0.0 explicitly selects all IPv4 interfaces.
    if (inet_pton(AF_INET, ip_address, &client_service.sin_addr) != 1)
    {
        lfrp_print_error("Invalid IPv4 listen address: %s\n", ip_address);
        return -1;
    }
    client_service.sin_port = htons(port);
    if (invalid_socket ==
        (listening_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP))
        )
    {
        lfrp_print_socket_error("socket()");
        return -1;
    }

    // Allow the port to be reused immediately after it is released.
    int opt = 1;
    setsockopt(listening_socket, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    set_listener_nonblocking(listening_socket);
    if (socket_error == bind(listening_socket,
        (sockaddr*)&client_service,
        sizeof(client_service)
    ))
    {
        lfrp_print_socket_error("bind()");
        close_native_socket(listening_socket);
        listening_socket = invalid_socket;
        return -1;
    }
    if (socket_error == listen(listening_socket, lfrp_default_backlog))
    {
        lfrp_print_socket_error("listen()");
        close_native_socket(listening_socket);
        listening_socket = invalid_socket;
        return -1;
    }
    printf("%s [Server]监听 %s:%d\n", get_current_time_string(), ip_address, port);

    return 0;
}
