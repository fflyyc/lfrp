#pragma once

#include <cstdint>
#include <vector>

// These records are copied by value when queued. The pointer is a shallow copy,
// so whichever queue receives the allocation is responsible for freeing it exactly once.
struct packet_buffer
{
    packet_buffer()
        : byte_length(0), buffer_ptr(nullptr), created_at_seconds(0)
    {
    }

    int byte_length;
    char* buffer_ptr;
    uint64_t created_at_seconds;
};
typedef std::vector<packet_buffer> packet_buffers;

struct send_buffer : public packet_buffer
{
    send_buffer()
        : send_offset(0)
    {
    }

    int send_offset;  // Bytes of the chosen send range already written by epoll.
};
typedef std::vector<send_buffer> send_buffers;

void delete_buffer_items(send_buffers& buffers, int index);
