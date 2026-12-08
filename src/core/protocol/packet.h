#pragma once

#include "core/packet_buffer.h"

#include <memory>

constexpr auto lfrp_magic_number = 0xFEEFFEEF;
constexpr int lfrp_pack_size_header = 12;
constexpr int lfrp_pack_size_auth = 16;
constexpr int lfrp_pack_size_data_beg = 20;
constexpr int lfrp_pack_size_data = 20;
constexpr int lfrp_pack_size_header_max = 20;

enum packet_type
{
    packet_type_auth_server = 1,  // 服务登录
    packet_type_auth_visitor,      // 访问者登录
    packet_type_heartbeat,       // 心跳
    packet_type_data_begin = 100,   // 数据包类型开始，区间包格式:MaginNum,type,len,SocketID
    packet_type_data,             // 数据包
    packet_type_data_end = 999,   // 数据包类型结束，用于分段结束，也用于业务结束
    packet_type_tunnel_begin = 1000,   // 通道之间的消息，不涉及业务
    packet_type_tunnel_end = 1999,   // 通道之间的消息，不涉及业务；用于分段结束，也用于业务结束
    packet_type_unknown = 10000,
};

void make_auth_packet(packet_buffer& buf, packet_type type, int service_number);
void make_data_begin_packet(packet_buffer& buf, int socket_id, int sequence);
void make_data_packet(packet_buffer& buf, int socket_id, int sequence, const char* data, int count);
void make_heartbeat_packet(packet_buffer& buf);
void make_data_end_packet(packet_buffer& buf, int socket_id, int sequence);
void make_tunnel_end_packet(packet_buffer& buf);
void initialize_packet_encryption(const char* key);
void encrypt_buffer(packet_buffer& buf);
// A null result means the wire bytes already contain plaintext.
std::unique_ptr<unsigned char[]> decrypt_packet_bytes(char* wire_bytes, int wire_length);
// Returns the wire length, zero for a partial header, or a negative error.
int parse_wire_packet_header(char* wire_bytes, int available, int& type_code, int& packet_length);
void get_info_from_buffer(packet_buffer& buf, int& type_code, int& byte_length, int& socket_id, int& sequence);
int parse_packet_header(char* buffer_ptr, int buffered_length, int& type_code, int& packet_length);
