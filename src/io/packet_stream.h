#pragma once

#include "core/logging.h"
#include "core/protocol/packet.h"
#include "io/socket_state.h"

constexpr int lfrp_recv_buffer_size = 10 * 1024;
constexpr int lfrp_buffer_size = 1024;

int parse_packet_header(lfrp_socket* socket_state);
char* get_socket_buffer(lfrp_socket* socket_state);
char* get_socket_encrypted_buffer(lfrp_socket* socket_state);
int lfrp_recv(lfrp_socket* socket_state, record_type type_code);                          // 数据流接收封装，返回值小于0错误，等于0断开，大于0正常
int lfrp_tunnel_aes_recv(lfrp_socket* socket_state, record_type type_code);
int add_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result);       // 通用获取数据，全解密
int add_tunnel_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result);    // 通道获取数据，只用解出包头
bool move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
bool move_send_aes_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
void fetch_one_packet(lfrp_socket* socket_state, char* destination_buffer);
void drop_one_packet(lfrp_socket* socket_state);
int get_last_packet_length_info(lfrp_socket* socket_state, int& buffered_length, int& packet_length);
