#pragma once

#include "core/packet_buffer.h"

#include <memory>

// Every frame starts with three 32-bit fields: magic, type, and plaintext length.
// Role registration adds a service number. Data frames add a connection ID and sequence number.
// The current codec writes these fields in native byte order; the golden tests record the x86 layout.
constexpr auto lfrp_magic_number = 0xFEEFFEEF;
constexpr int lfrp_pack_size_header = 12;
constexpr int lfrp_pack_size_auth = 16;
constexpr int lfrp_pack_size_data_beg = 20;
constexpr int lfrp_pack_size_data = 20;
constexpr int lfrp_pack_size_header_max = 20;

enum packet_type
{
    packet_type_auth_server = 1,  // Service authentication.
    packet_type_auth_visitor,      // Visitor authentication.
    packet_type_heartbeat,       // Heartbeat.
    packet_type_data_begin = 100,   // Start of the data packet range. Packets carry a magic number, type, length, and socket ID.
    packet_type_data,             // Data packet.
    packet_type_data_end = 999,   // End of the data packet range. Marks the end of a segment or business connection.
    packet_type_tunnel_begin = 1000,   // Start of the range for tunnel control messages.
    packet_type_tunnel_end = 1999,   // End of the tunnel control range. Marks the end of a segment or business connection.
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
