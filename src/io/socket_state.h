#pragma once

#include "core/packet_buffer.h"
#include "platform/socket_ops.h"

#include <map>

constexpr socket_event_mask lfrp_op_read = 0x10;
constexpr socket_event_mask lfrp_op_write = 0x20;

// The backend manages the socket handle and its event registrations. This object
// owns the receive allocations and queued sends that belong to that connection.
class lfrp_socket
{
public:
    lfrp_socket();
    ~lfrp_socket();

    void init_member();
    void clear_buffer();

public:
    socket_handle sock;
    socket_event_mask event_flags;                   // The epoll loop also uses these flags for worker handoff events.
    int packet_magic;
    int service_number;          // The authentication packet carries the service number to identify the upstream service.
    int socket_id;              // Select uses the visitor's socket ID from packet_type_data_begin. The tunnel socket stores it temporarily.
                                // Epoll uses a virtual, incrementing ID to avoid descriptor reuse. The service number and virtual ID identify the connection end to end.

    int packet_sequence;               // Sequence number for this socket ID.

    // The decoded head frame is cached here until the application consumes it.
    int type_code;                  // Type of the received packet.
    int packet_length;               // Packet length, including the 12-byte base header.
    // Receive buffers.
    int buffered_length;
    char inline_buffer[lfrp_elem_buffer_size]; // Starts with the magic number, type, and packet length in the first 12 bytes. May hold multiple packets.
    char* buffer_ptr;            // Use heap storage when the data outgrows the inline buffer.
    int buffer_capacity;              // Allocated size of the heap buffer.

    // Pending sends.
    // Tunnel links queue encoded frames. Business sockets queue bytes for a plain TCP peer.
    send_buffers send_queue;

    unsigned int accepted_at_seconds;    // Time the connection was accepted.
    unsigned int last_receive_seconds;  // Time of the last data or heartbeat to detect stale connections.

    uint64_t created_at_seconds;

    // Wire bytes are kept separately so a read may end in the middle of a frame.
    char inline_wire_buffer[lfrp_elem_buffer_size];
    char* wire_buffer_ptr;           // Raw tunnel bytes received over TCP.
    int wire_buffered_length;
    int wire_buffer_capacity;
};

typedef std::vector<lfrp_socket*> socket_vector;
typedef std::map<int, lfrp_socket*> socket_map;         // Business endpoints index their connections by socket ID.

void close_lfrp_socket(lfrp_socket* socket_state);
