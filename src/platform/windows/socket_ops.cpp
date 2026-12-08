#include "platform/socket_ops.h"

#pragma comment(lib, "ws2_32.lib")

int initialize_platform_sockets()
{
    WSADATA wsa_data;
    const int result = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (result != 0)
        WSASetLastError(result);
    return result;
}

void cleanup_platform_sockets()
{
    WSACleanup();
}

int get_last_socket_error()
{
    return WSAGetLastError();
}

void close_native_socket(socket_handle sock)
{
    closesocket(sock);
}

int set_socket_blocking(socket_handle sock, bool blocking)
{
    unsigned long mode = blocking ? 0 : 1;
    return ioctlsocket(sock, FIONBIO, &mode);
}

int set_listener_nonblocking(socket_handle sock)
{
    return set_socket_blocking(sock, false);
}

int set_socket_timeout(socket_handle sock, int option)
{
    const int milliseconds = socket_timeout_seconds * 1000;
    return setsockopt(sock, SOL_SOCKET, option, reinterpret_cast<const char*>(&milliseconds), sizeof(milliseconds));
}

bool is_retryable_send_error(int error_code)
{
    return error_code == WSAEWOULDBLOCK;
}

bool is_connect_pending_error(int error_code)
{
    return error_code == WSAEWOULDBLOCK;
}

void lfrp_sleep(unsigned int duration)
{
    Sleep(duration);
}

uint64_t get_current_milliseconds()
{
    return GetTickCount();
}

unsigned int get_current_seconds()
{
    return GetTickCount() / 1000;
}

int default_business_port()
{
    return 10001;
}
