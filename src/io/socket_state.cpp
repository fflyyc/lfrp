#include "io/socket_state.h"
#include "core/protocol/packet.h"

#include <cstring>

lfrp_socket::lfrp_socket()
{
    init_member();
}

lfrp_socket::~lfrp_socket()
{
    // Backend teardown handles the descriptor before deleting the state.
    // Keeping handle cleanup there lets epoll unregister events and defer native close.
    clear_buffer();
}

void lfrp_socket::init_member()
{
    sock = invalid_socket;
    event_flags = 0;
    packet_magic = lfrp_magic_number;
    type_code = packet_type_unknown;
    packet_length = 0;
    service_number = -1;
    socket_id = invalid_socket;
    packet_sequence = 0;
    accepted_at_seconds = 0;
    last_receive_seconds = 0;

    buffered_length = 0;
    buffer_ptr = nullptr;
    buffer_capacity = 0;
    memset(inline_buffer, 0, lfrp_elem_buffer_size);

    // Apart from destruction, only tunnel sockets call clear_buffer. Keep their timestamps.
    //created_at_seconds = get_current_milliseconds();

    wire_buffer_ptr = nullptr;
    wire_buffer_capacity = 0;
    wire_buffered_length = 0;
    memset(inline_wire_buffer, 0, lfrp_elem_buffer_size);
}

void lfrp_socket::clear_buffer()
{
    // This can also run when an existing tunnel is reset. Discard partial reads and
    // pending writes so bytes from an old connection never enter a replacement stream.
    if (buffer_ptr)
    {
        delete[] buffer_ptr;
        buffer_ptr = nullptr;
        buffer_capacity = 0;
    }

    if (wire_buffer_ptr)
    {
        delete[] wire_buffer_ptr;
        wire_buffer_ptr = nullptr;
        wire_buffer_capacity = 0;
    }
    wire_buffered_length = 0;
    memset(inline_wire_buffer, 0, lfrp_elem_buffer_size);

    event_flags = 0;
    type_code = packet_type_unknown;
    buffered_length = 0;
    packet_length = 0;
    //service_number = -1;
    socket_id = invalid_socket;
    packet_sequence = 0;
    memset(inline_buffer, 0, lfrp_elem_buffer_size);

    created_at_seconds = 0;

    for (int i = 0; i < send_queue.size(); i++)
    {
        send_buffer& buf = send_queue[i];
        if (buf.buffer_ptr)
        {
            delete[] buf.buffer_ptr;
        }
    }
    send_queue.clear();
}
