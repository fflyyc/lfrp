#include "io/socket_state.h"
#include "core/protocol/packet.h"

#include <cstring>

lfrp_socket::lfrp_socket()
{
    init_member();
}

lfrp_socket::~lfrp_socket()
{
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

    // 除了析构，只有Tun会clear_buffer，没必要清除时间
    //created_at_seconds = get_current_milliseconds();

#ifdef lfrp_use_aes
    encrypted_buffer_ptr = nullptr;
    encrypted_buffer_capacity = 0;
    encrypted_buffered_length = 0;
    memset(inline_encrypted_buffer, 0, lfrp_elem_buffer_size);
#endif
}

void lfrp_socket::clear_buffer()
{
    if (buffer_ptr)
    {
        delete[] buffer_ptr;
        buffer_ptr = nullptr;
        buffer_capacity = 0;
    }

#ifdef lfrp_use_aes
    if (encrypted_buffer_ptr)
    {
        delete[] encrypted_buffer_ptr;
        encrypted_buffer_ptr = nullptr;
        encrypted_buffer_capacity = 0;
    }
    encrypted_buffered_length = 0;
    memset(inline_encrypted_buffer, 0, lfrp_elem_buffer_size);
#endif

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
