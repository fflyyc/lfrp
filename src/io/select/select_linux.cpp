#include "io/select/select_native.h"

int wait_select(socket_handle max_socket, fd_set* read_fds, fd_set* write_fds,
                fd_set* error_fds, timeval* timeout)
{
    return select(max_socket + 1, read_fds, write_fds, error_fds, timeout);
}

bool should_process_select_set(const fd_set&)
{
    // Preserve the Linux loop's dispatch; its handlers inspect each descriptor.
    return true;
}

bool select_supports_socket(socket_handle sock)
{
    // Linux represents fd_set as a bitmap indexed by descriptor.
    return sock >= 0 && sock < FD_SETSIZE;
}
