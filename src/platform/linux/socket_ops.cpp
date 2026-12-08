#include "platform/socket_ops.h"

#include <cerrno>
#include <fcntl.h>
#include <sys/time.h>
#include <unistd.h>

int initialize_platform_sockets()
{
    return 0;
}

void cleanup_platform_sockets()
{
}

int get_last_socket_error()
{
    return errno;
}

void close_native_socket(socket_handle sock)
{
    close(sock);
}

int set_socket_blocking(socket_handle sock, bool blocking)
{
    const int flags = fcntl(sock, F_GETFL, 0);
    return fcntl(sock, F_SETFL, blocking ? flags & ~O_NONBLOCK : flags | O_NONBLOCK);
}

int set_listener_nonblocking(socket_handle sock)
{
    return fcntl(sock, F_SETFL, O_NONBLOCK);
}

int set_socket_timeout(socket_handle sock, int option)
{
    const timeval timeout = {socket_timeout_seconds, 0};
    return setsockopt(sock, SOL_SOCKET, option, &timeout, sizeof(timeout));
}

bool is_retryable_send_error(int error_code)
{
    return error_code == EAGAIN || error_code == EWOULDBLOCK || error_code == EINTR;
}

bool is_connect_pending_error(int error_code)
{
    return error_code == EINPROGRESS || error_code == EINTR;
}

void lfrp_sleep(unsigned int duration)
{
    sleep(duration);
}

uint64_t get_current_milliseconds()
{
    timeval now;
    gettimeofday(&now, nullptr);
    return static_cast<uint64_t>(now.tv_sec) * 1000 + now.tv_usec / 1000;
}

unsigned int get_current_seconds()
{
    timeval now;
    gettimeofday(&now, nullptr);
    return now.tv_sec;
}

int default_business_port()
{
    return 10001;
}
