#include "client_config.h"
#include "core/logging.h"
#include "io/packet_stream.h"
#include "io/sequence_state.h"
#include "io/socket_connect.h"
#include "io/select/select_loop.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <thread>


namespace
{
client_config active_config;

// 客户侧连接失败，需要通知服务侧清掉这条连接
void do_bus_socket_err(lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    int sequence = get_next_sequence(seq_client, socket_state->sock);
    remove_sequence_key(socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    if (tunnel_socket && tunnel_socket->sock != invalid_socket)
    {
        queue_wire_packet(*tunnel_socket, buf);
        tunnel_socket->event_flags = lfrp_op_write;
    }
}

void handle_tunnel_packet(lfrp_socket* tunnel_socket, socket_map& map_local_svr)
{
    if (tunnel_socket->type_code == packet_type_data_end)
    { // 客户端断开
        socket_map::iterator iter = map_local_svr.find(tunnel_socket->socket_id);
        if (iter != map_local_svr.end())
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // 服务侧断开，也要同时断开业务侧连接
            remove_sequence_key(iter->second->sock);  // 客户端断开，从map中删除
            close_lfrp_socket(iter->second);
            delete iter->second;
            map_local_svr.erase(iter);
        }

        // 取掉结束包
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code > packet_type_data_begin && tunnel_socket->type_code <= packet_type_data_end)
    {
        socket_map::iterator iter = map_local_svr.find(tunnel_socket->socket_id);
        if (iter != map_local_svr.end())
        {
            lfrp_socket* socket_state = iter->second;
            if (socket_state->sock != invalid_socket)
            {
                lfrp_print_info("%s Cli %s,%d: Tun send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
                if (move_send_packet(tunnel_socket, socket_state))
                {
                    socket_state->event_flags = lfrp_op_write;
                }
            }
        }
        else
        {
            // 客户侧连接失败，需要通知服务侧清掉这条连接，此时SocketID用包里的，seq为0
            //do_bus_socket_err(socket_state, tunnel_socket);
            send_buffer buf;
            make_data_end_packet(buf, tunnel_socket->socket_id, 0);
            if (tunnel_socket && tunnel_socket->sock != invalid_socket)
            {
                queue_wire_packet(*tunnel_socket, buf);
                tunnel_socket->event_flags = lfrp_op_write;
            }

            // 没有对应端，取掉包
            drop_one_packet(tunnel_socket);
        }
    }
    else if (tunnel_socket->type_code == packet_type_tunnel_end)
    { // 服务端通道整个断开，清掉所有相关业务连接；其实server异常了，也会同步关闭vistor，不会收到这条
        for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
        {
            close_lfrp_socket(iter->second);
            delete iter->second;
        }
        map_local_svr.clear();

        // 取掉结束包
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code == packet_type_heartbeat)
    { // 心跳包
        // 取掉包
        drop_one_packet(tunnel_socket);
    }
    else
    { // 不认识的包
        lfrp_print_error("%s Svr %s,%d: receive illeage packe type %d size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->type_code, tunnel_socket->packet_length);
        drop_one_packet(tunnel_socket);
    }
}

int read_tunnel_socket(lfrp_socket* tunnel_socket, socket_map& map_local_svr)
{
    int result = lfrp_recv(tunnel_socket, record_type_tun_recv);
    if (result <= 0)
    {
        lfrp_print_error("%s Cli %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
        close_lfrp_socket(tunnel_socket);
        // 通道关闭，所有客户侧连接清掉
        for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
        {
            if (iter->second->sock != invalid_socket)
            {
                lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because tun socket disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                close_lfrp_socket(iter->second);
                delete iter->second;
            }
        }
        map_local_svr.clear();
        return -1;
    }

    while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
    {
        lfrp_print_info("%s Cli %s,%d: Tun recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
        handle_tunnel_packet(tunnel_socket, map_local_svr);
    }
    return 0;
}

int read_business_sockets(lfrp_socket* tunnel_socket, socket_map& map_local_svr, fd_set& read_fd_set)
{
    int status = 0;
    for (auto iter = map_local_svr.begin(); iter != map_local_svr.end();)
    {
        lfrp_socket* socket_state = iter->second;
        if (socket_state->sock == invalid_socket || !FD_ISSET(socket_state->sock, &read_fd_set))
        {
            ++iter;
            continue;
        }

        char buffer[lfrp_recv_buffer_size];
        int received = recv(socket_state->sock, buffer, lfrp_recv_buffer_size, 0);
        if (received <= 0)
        {
            lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because read err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, received, get_last_socket_error());
            do_bus_socket_err(socket_state, tunnel_socket);
            close_lfrp_socket(socket_state);
            delete socket_state;
            iter = map_local_svr.erase(iter);
            status = -1;
            continue;
        }

        socket_state->last_receive_seconds = get_current_seconds();
        int sequence = get_next_sequence(seq_client, socket_state->sock);
        send_buffer packet;
        make_data_packet(packet, socket_state->sock, sequence, buffer, received);
        queue_wire_packet(*tunnel_socket, packet);
        tunnel_socket->event_flags = lfrp_op_write;
        ++iter;
    }
    return status;
}

int process_read(lfrp_socket* tunnel_socket, socket_map& map_local_svr, fd_set& read_fd_set)
{
    if (FD_ISSET(tunnel_socket->sock, &read_fd_set)
        && read_tunnel_socket(tunnel_socket, map_local_svr) < 0)
    {
        return -1;
    }
    return read_business_sockets(tunnel_socket, map_local_svr, read_fd_set);
}

int process_write(lfrp_socket* tunnel_socket, socket_map& map_svr, fd_set& write_fd_set)
{
    if (tunnel_socket->sock != invalid_socket
        && tunnel_socket->event_flags == lfrp_op_write
        && FD_ISSET(tunnel_socket->sock, &write_fd_set)
        && !flush_select_send_queue(*tunnel_socket))
    {
        close_lfrp_socket(tunnel_socket);
        for (const auto& entry : map_svr)
        {
            close_lfrp_socket(entry.second);
            delete entry.second;
        }
        map_svr.clear();
        return -1;
    }

    int handler_result = 0;
    for (auto iter = map_svr.begin(); iter != map_svr.end();)
    {
        lfrp_socket* socket_state = iter->second;
        if (socket_state->sock == invalid_socket || socket_state->event_flags != lfrp_op_write
            || flush_select_send_queue(*socket_state, lfrp_pack_size_data))
        {
            ++iter;
            continue;
        }

        do_bus_socket_err(socket_state, tunnel_socket);
        close_lfrp_socket(socket_state);
        delete socket_state;
        iter = map_svr.erase(iter);
        handler_result = -1;
    }
    return handler_result;
}

void send_tun_login(lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    make_auth_packet(buf, packet_type_auth_visitor, active_config.service_number);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

void send_new_client_begin(lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    const int sequence = get_next_sequence(seq_client, socket_state->sock);
    make_data_begin_packet(buf, socket_state->socket_id, sequence);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

int main_select(socket_handle& listening_socket)
{
    int result = 0;
    lfrp_socket tunnel_endpoint;
    socket_map map_svr;    // 业务服务代理连接

    if (connect_socket(tunnel_endpoint.sock, active_config.tunnel_host.c_str(), active_config.tunnel_port) != 0)
    {
        tunnel_endpoint.sock = invalid_socket;
        printf("%s connect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
    }
    else
    {
        send_tun_login(&tunnel_endpoint);
    }

    unsigned int last_tunnel_seconds = get_current_seconds();
    unsigned int last_heartbeat_seconds = get_current_seconds();
    lfrp_socket listen_socket_handle;
    listen_socket_handle.sock = listening_socket;
    while (true)
    {
        //循环判断是否有请求需要处理
        fd_set read_fd_set, write_fd_set;
        while (true)
        {
            bool fds_set = false;
            FD_ZERO(&read_fd_set);
            FD_ZERO(&write_fd_set);
            FD_SET(listen_socket_handle.sock, &read_fd_set);
            socket_handle max_socket = listen_socket_handle.sock;
            if (tunnel_endpoint.sock != invalid_socket)
            {
                lfrp_set_fds(&tunnel_endpoint, read_fd_set, write_fd_set);
                max_socket = std::max<socket_handle>(max_socket, tunnel_endpoint.sock);
                fds_set = true;
            }
            for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
            {
                lfrp_socket* socket_state = iter->second;
                if (socket_state && socket_state->sock != invalid_socket)
                {
                    lfrp_set_fds(socket_state, read_fd_set, write_fd_set);
                    max_socket = std::max<socket_handle>(max_socket, socket_state->sock);
                    fds_set = true;
                }
            }

            if (fds_set)
            {
                timeval timeval_select = { 5, 0 };
                //这个操作会被阻塞
                result = wait_select(max_socket, &read_fd_set, &write_fd_set, NULL, &timeval_select);
                if (result == 0)
                {
                    unsigned int now_seconds = get_current_seconds();
                    if (tunnel_endpoint.sock != invalid_socket && now_seconds - last_heartbeat_seconds > 10)
                    { // 10秒心跳
                        last_heartbeat_seconds = now_seconds;
                        send_buffer buf;
                        make_heartbeat_packet(buf);
                        queue_wire_packet(tunnel_endpoint, buf);
                        tunnel_endpoint.event_flags = lfrp_op_write;
                    }
                }

                if (FD_ISSET(listening_socket, &read_fd_set))
                {
                    //socket可用了，这时accept一定会立刻返回成功或失败 这里需要处理最大连接数
                    socket_handle new_client_socket = accept(listening_socket, NULL, NULL);
                    if (new_client_socket != invalid_socket)
                    {
                        lfrp_print_error("%s Cli %s,%d: accept new socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, new_client_socket);

                        int enable = 1;
                        if (setsockopt(new_client_socket, IPPROTO_TCP, TCP_NODELAY, (char*)&enable, sizeof(enable)) == socket_error)
                        {
                            lfrp_print_error("%s Cli %s,%d: accept socket setopt TCP_NODELAY error\n", get_current_time_string(), __FUNCTION__, __LINE__);
                        }

                        lfrp_socket* socket_state = new lfrp_socket;
                        socket_state->sock = new_client_socket;
                        socket_state->socket_id = new_client_socket;
                        map_svr.insert(std::make_pair(socket_state->socket_id, socket_state));
                        send_new_client_begin(socket_state, &tunnel_endpoint);
                    }
                    //break;
                }

                //其他socket可用了，判断哪些能读，哪些能写
                if (should_process_select_set(read_fd_set))
                {
                    result = process_read(&tunnel_endpoint, map_svr, read_fd_set);
                }
                if (should_process_select_set(write_fd_set))
                {
                    result |= process_write(&tunnel_endpoint, map_svr, write_fd_set);
                }
            }
            else
            {
                result = -1;
            }

            //if (result == -1)
            {
                // 没有业务，释放CPU
                if (!fds_set)
                {
                    lfrp_sleep(1);
                }

                unsigned int now_seconds = get_current_seconds();
                // 通道连接失败要重连，但需要有间隔
                if (tunnel_endpoint.sock == invalid_socket && now_seconds - last_tunnel_seconds > 5)
                {
                    lfrp_print_error("%s Cli %s,%d: connect_socket %s:%d\n", get_current_time_string(), __FUNCTION__, __LINE__, active_config.tunnel_host.c_str(), active_config.tunnel_port);
                    if (connect_socket(tunnel_endpoint.sock, active_config.tunnel_host.c_str(), active_config.tunnel_port) != 0)
                    {
                        tunnel_endpoint.sock = invalid_socket;
                        printf("%s reconnect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
                        //return -1;
                    }
                    else
                    {
                        tunnel_endpoint.clear_buffer();  //  bind在timewait时会进这里，但实际发不出去，等后面真连成功会有多个认证包
                        send_tun_login(&tunnel_endpoint);
                    }
                    last_tunnel_seconds = now_seconds;
                }
            }
        }
    }

    return 0;
}
} // namespace

int run_client(const client_config& config)
{
    active_config = config;
    int result = 0;
    // 监听端口
    socket_handle listening_socket = invalid_socket;
    result = listen_socket(listening_socket, config.server_host.c_str(), config.server_port);
    if (result != 0)
    {
        return 1;
    };


    main_select(listening_socket);
    return 0;
}
