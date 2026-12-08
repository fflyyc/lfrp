#pragma once

#include <socket_native.h>

int wait_select(socket_handle max_socket, fd_set* read_fds, fd_set* write_fds,
                fd_set* error_fds, timeval* timeout);
bool should_process_select_set(const fd_set& fds);
bool select_supports_socket(socket_handle sock);
