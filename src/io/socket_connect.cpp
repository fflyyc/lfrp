#include "io/socket_connect.h"
#include "core/logging.h"

constexpr int lfrp_default_backlog = 10240;

int pre_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    // Create the socket.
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
    sockaddr_in addr_srv;
    addr_srv.sin_addr.s_addr = inet_addr(ip_address);
    addr_srv.sin_family = AF_INET;
    addr_srv.sin_port = htons(port);

    /* Use a nonblocking connection. */
    int operation_result = set_socket_blocking(connecting_socket, false);
    if (operation_result != socket_no_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d ioctlsocket error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, operation_result);
    }

    int conn_ret = connect(connecting_socket, (sockaddr*)&addr_srv, sizeof(sockaddr));
    return conn_ret;
}

int listen_socket(socket_handle& listening_socket, const char* ip_address, int port)
{
    struct sockaddr_in client_service;
    listening_socket = invalid_socket;
    int result = 0;

    client_service.sin_family = AF_INET;
    //client_service.sin_addr.s_addr = inet_addr(ip_address);
    client_service.sin_addr.s_addr = htonl(INADDR_ANY);  // Allow the tunnel service to bind to any local address.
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
        return -1;
    }
    if (socket_error == listen(listening_socket, lfrp_default_backlog))
    {
        lfrp_print_socket_error("listen()");
        close_native_socket(listening_socket);
        return -1;
    }
    printf("%s [Server]监听 %s:%d\n", get_current_time_string(), ip_address, port);

    return 0;
}
