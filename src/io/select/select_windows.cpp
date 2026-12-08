#include "io/select/select_native.h"

int wait_select(socket_handle, fd_set* read_fds, fd_set* write_fds,
                fd_set* error_fds, timeval* timeout)
{
    return select(0, read_fds, write_fds, error_fds, timeout);
}

bool should_process_select_set(const fd_set& fds)
{
    return fds.fd_count > 0;
}
