#include "core/packet_buffer.h"

void delete_buffer_items(send_buffers& buffers, int index)
{
    send_buffers tmp_buf;
    for (size_t i = index; i < buffers.size(); i++)
    {
        tmp_buf.push_back(buffers[i]);
    }
    buffers = tmp_buf;
}
