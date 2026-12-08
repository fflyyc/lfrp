#include "tunnel_connections.h"
#include "core/logging.h"
#include "io/packet_stream.h"

void close_server_socket(socket_pair& pair)
{
    close_lfrp_socket(pair.server_side);
    if (pair.visitor_side)
    {
        lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because server disconnet\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->sock);
        close_lfrp_socket(pair.visitor_side);
    }
}

void close_visitor_socket(socket_pair& pair)
{
    // Send an end message to the server when the visitor disconnects.
    send_buffer buf;
    make_tunnel_end_packet(buf);
    queue_wire_packet(*pair.server_side, buf);
    pair.server_side->event_flags = lfrp_op_write;
    close_lfrp_socket(pair.visitor_side);
    delete pair.visitor_side;
    pair.visitor_side = nullptr;
}
