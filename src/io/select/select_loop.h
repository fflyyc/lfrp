#pragma once

#include "io/socket_state.h"
#include "io/select/select_native.h"

void lfrp_set_fds(lfrp_socket* socket_state, fd_set& read_fd_set, fd_set& write_fd_set);
int connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
