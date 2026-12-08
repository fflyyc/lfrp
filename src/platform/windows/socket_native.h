#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

using socket_handle = SOCKET;
using socket_event_mask = DWORD;
using socket_option_length = int;

constexpr socket_handle invalid_socket = INVALID_SOCKET;
constexpr int socket_error = SOCKET_ERROR;
constexpr int socket_no_error = NO_ERROR;
constexpr int lfrp_send_flags = 0;
constexpr int lfrp_elem_buffer_size = 1024 * 1024;
constexpr int socket_timeout_seconds = 2;
