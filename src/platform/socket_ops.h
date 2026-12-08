#pragma once

#include <cstdint>
#include <socket_native.h>

int initialize_platform_sockets();
void cleanup_platform_sockets();
int get_last_socket_error();
void close_native_socket(socket_handle sock);
int set_socket_blocking(socket_handle sock, bool blocking);
int set_listener_nonblocking(socket_handle sock);
int set_socket_timeout(socket_handle sock, int option);
bool is_retryable_send_error(int error_code);
bool is_connect_pending_error(int error_code);

// The original retry delay uses milliseconds on Windows and seconds on Linux.
void lfrp_sleep(unsigned int duration);
uint64_t get_current_milliseconds();
unsigned int get_current_seconds();
int default_business_port();
