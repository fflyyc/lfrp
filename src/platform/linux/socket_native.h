#pragma once

#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

using socket_handle = int;
using socket_event_mask = unsigned int;
using socket_option_length = socklen_t;

constexpr socket_handle invalid_socket = -1;
constexpr int socket_error = -1;
constexpr int socket_no_error = 0;
constexpr int lfrp_send_flags = MSG_NOSIGNAL;
constexpr int lfrp_elem_buffer_size = 16 * 1024;
constexpr int socket_timeout_seconds = 3;
