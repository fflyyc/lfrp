#include "tunnel_connections.h"
#include "core/logging.h"
#include "core/protocol/packet.h"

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
    // 访问者关闭，发结束消息给Server
    send_buffer buf;
    make_tunnel_end_packet(buf);
#ifdef lfrp_use_aes
    // lfrp_tunnel的send_queue里存AES加密后的数据，避免重复加解密
    encrypt_buffer(buf);
#endif
    pair.server_side->send_queue.push_back(buf);
    pair.server_side->event_flags = lfrp_op_write;
    close_lfrp_socket(pair.visitor_side);
    delete pair.visitor_side;
    pair.visitor_side = nullptr;
}
