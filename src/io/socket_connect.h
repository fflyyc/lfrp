#pragma once

#include "platform/socket_ops.h"

#include <cstdio>

#define lfrp_print_socket_error(e) fprintf(stderr, "\n[Server]%s 执行失败: %d\n", e, get_last_socket_error())

int pre_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
int process_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
int listen_socket(socket_handle& listening_socket, const char* ip_address, int port);
