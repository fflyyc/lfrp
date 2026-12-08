#include "core/packet_buffer.h"

void delete_buffer_items(send_buffers& buffers, int index)
{
    buffers.erase(buffers.begin(), buffers.begin() + index);
}
