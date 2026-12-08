#pragma once

#include "core/logging.h"
#include "core/protocol/packet.h"
#include "io/socket_state.h"

constexpr int lfrp_recv_buffer_size = 10 * 1024;
constexpr int lfrp_buffer_size = 1024;

enum class tunnel_receive_stage
{
    awaiting_auth,
    forwarding,
};

int parse_packet_header(lfrp_socket* socket_state);
char* get_socket_buffer(lfrp_socket* socket_state);
void queue_wire_packet(lfrp_socket& socket_state, send_buffer& packet);
int lfrp_recv(lfrp_socket* socket_state, record_type type_code);                          // Receive stream data. A negative result means an error, zero means disconnect, and a positive result means success.
int lfrp_tunnel_recv(lfrp_socket* socket_state, tunnel_receive_stage stage);
int add_packet_recv_data(lfrp_socket* socket_state, char* data, int count);
int add_tunnel_recv_data(lfrp_socket* socket_state, char* data, int count, tunnel_receive_stage stage);
bool move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
bool move_send_wire_packets(lfrp_socket* source_socket, lfrp_socket* destination_socket);
void fetch_one_packet(lfrp_socket* socket_state, char* destination_buffer);
void drop_one_packet(lfrp_socket* socket_state);
