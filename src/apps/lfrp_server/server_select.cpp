#include "server_config.h"
#include "global.h"
#include "aes.h"
#include "io/select/select_loop.h"
#include <algorithm>

namespace
{
server_config active_config;

// 业务服务连接失败，需要通知client侧清掉这条连接
void do_bus_socket_err(lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    int sequence = get_next_sequence(seq_server, socket_state->sock);
    remove_sequence_key(socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    if (tunnel_socket && tunnel_socket->sock != invalid_socket)
    {
        tunnel_socket->send_queue.push_back(buf);
        tunnel_socket->event_flags = lfrp_op_write;
    }
}

int process_read(lfrp_socket* tunnel_socket, socket_map& map_business_svr, fd_set& read_fd_set)
{
    int handler_result = 0;
    int result = 0;
    if (FD_ISSET(tunnel_socket->sock, &read_fd_set))
    {
        int result = lfrp_recv(tunnel_socket, record_type_tun_recv);
        if (result <= 0)
        {
            lfrp_print_error("%s Svr %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
            close_lfrp_socket(tunnel_socket);
            // 通道关闭，所有业务服务连接清掉
            for (socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
            {
                if (iter->second->sock != invalid_socket)
                {
                    lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because tun socket disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                    close_lfrp_socket(iter->second);
                    delete iter->second;
                }
            }
            map_business_svr.clear();
            handler_result = -1;
        }
        else
        {
            // 包收完全了
            while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
            {
                lfrp_print_info("%s Svr %s,%d: Tun recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
                if (tunnel_socket->type_code == packet_type_data_begin)
                {
                    lfrp_socket* socket_state = new lfrp_socket;
                    socket_map::iterator iter = map_business_svr.find(tunnel_socket->socket_id);
                    if (iter != map_business_svr.end())
                    {
                        lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because the same sockeID send DataBeg\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                        // 相同Client侧SocketID还有业务连接，正常是客户端复用SocketID，而本服务未清除
                        close_lfrp_socket(iter->second);
                        delete iter->second;
                        map_business_svr.erase(iter);
                    }

                    // 新的Client连接过来，配套一条连到业务服务
                    if (connect_socket(socket_state->sock, active_config.server_host.c_str(), active_config.server_port) != 0)
                    {
                        printf("%s connect() Svr Failed: %d\n", get_current_time_string(), get_last_socket_error());
                        // 连接业务服务失败，需要通知client侧清掉这条连接
                        do_bus_socket_err(socket_state, tunnel_socket);
                        delete socket_state;
                    }
                    else
                    {
                        socket_state->socket_id = tunnel_socket->socket_id;
                        map_business_svr.insert(std::make_pair(socket_state->socket_id, socket_state));
                    }

                    // 取掉起始包
                    drop_one_packet(tunnel_socket);
                }
                else if (tunnel_socket->type_code == packet_type_data_end)
                { // 客户端断开
                    socket_map::iterator iter = map_business_svr.find(tunnel_socket->socket_id);
                    if (iter != map_business_svr.end())
                    {
                        lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                        // 客户侧断开，也要同时断开业务侧连接
                        remove_sequence_key(iter->second->sock);  // 客户端断开，从map中删除
                        close_lfrp_socket(iter->second);
                        delete iter->second;
                        map_business_svr.erase(iter);
                    }

                    // 取掉结束包
                    drop_one_packet(tunnel_socket);
                }
                else if (tunnel_socket->type_code > packet_type_data_begin && tunnel_socket->type_code <= packet_type_data_end)
                {
                    socket_map::iterator iter = map_business_svr.find(tunnel_socket->socket_id);
                    if (iter != map_business_svr.end())
                    {
                        if (move_send_packet(tunnel_socket, iter->second))
                        {
                            iter->second->event_flags = lfrp_op_write;
                        }
                    }
                    else
                    {
                        // todo, 如果服务侧关闭，或没连成功，这里会空转？
                        // 连接没成功没关系，能保证先收到连接包头已经建出来lfrp_socket；
                        // 但业务服务侧关闭后，客户端可能还是会发包过来，此时丢弃包，并报错
                        lfrp_print_error("%s Svr %s,%d: Tun recv socketID %d Data, but can't find BusSvr\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id);
                        // 取掉无效连接的包避免空转
                        drop_one_packet(tunnel_socket);
                    }
                }
                else if (tunnel_socket->type_code == packet_type_tunnel_end)
                { // 客户端通道整个断开，清掉所有相关业务连接
                    for (socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
                    {
                        close_lfrp_socket(iter->second);
                        delete iter->second;
                    }
                    map_business_svr.clear();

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
        }
    }

    socket_vector deleted_sockets;
    for (socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
    {
        lfrp_socket* socket_state = iter->second;
        if (socket_state->sock != invalid_socket)
        {
            if (FD_ISSET(socket_state->sock, &read_fd_set))
            {
                char inline_buffer[lfrp_recv_buffer_size];
                int result = recv(socket_state->sock, inline_buffer, lfrp_recv_buffer_size, 0);
                if (result == socket_error || result == 0)
                {
                    lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because read err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock, result, get_last_socket_error());
                    // 连接业务服务失败，需要通知client侧清掉这条连接
                    do_bus_socket_err(socket_state, tunnel_socket);
                    close_lfrp_socket(socket_state);
                    deleted_sockets.push_back(socket_state);
                    handler_result = -1;
                }
                else if (result > 0)
                {
                    //record_socket_data(record_type_bus_recv, socket_state->sock, Buffer, result);
                    socket_state->last_receive_seconds = get_current_seconds();
                    int sequence = get_next_sequence(seq_server, socket_state->sock);
                    lfrp_print_info("%s Svr %s,%d: Svr socketID %d recv from BusinessServer pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->first, result, sequence);

                    send_buffer buf;
                    buf.buffer_ptr = new char[lfrp_pack_size_data + result];
                    buf.byte_length = lfrp_pack_size_data + result;
                    int* data_ptr = (int*)buf.buffer_ptr;
                    data_ptr[0] = lfrp_magic_number;
                    data_ptr[1] = packet_type_data;
                    data_ptr[2] = buf.byte_length;
                    data_ptr[3] = iter->first; // 使用客户端的SocketID
                    data_ptr[4] = sequence;
                    memcpy(buf.buffer_ptr + lfrp_pack_size_data, inline_buffer, result);
                    tunnel_socket->send_queue.push_back(buf);
                    tunnel_socket->event_flags = lfrp_op_write;
                }
            }
        }
    }

    //删掉无效的连接
    for (int i = 0; i < deleted_sockets.size(); i++)
    {
        if (deleted_sockets[i])
        {
            for (socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
            {
                if (deleted_sockets[i] == iter->second)
                {
                    map_business_svr.erase(iter);
                    break;
                }
            }
            delete deleted_sockets[i];
        }
    }

    return handler_result;
}

int process_write(lfrp_socket* tunnel_socket, socket_map& map_svr, fd_set& write_fd_set)
{
    int handler_result = 0;
    int result = 0;
    if (tunnel_socket->sock != invalid_socket && FD_ISSET(tunnel_socket->sock, &write_fd_set))
    {
        if (tunnel_socket->event_flags == lfrp_op_write)
        {
            for (int i = 0; i < tunnel_socket->send_queue.size(); i++)
            {
                send_buffer& buf = tunnel_socket->send_queue[i];

                int type_code, payload_packet_length, socket_id, sequence;
                get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
                lfrp_print_info("%s Svr %s,%d: Tun send socketID %d pack to TunSvr size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length, sequence);

                // 发送前加密
                char* send_buffer_ptr = buf.buffer_ptr;
                int send_length = buf.byte_length;
#ifdef lfrp_use_aes
                aes_cipher cipher;
                send_buffer_ptr = (char*)cipher.encrypt(buf.buffer_ptr, buf.byte_length, send_length, true);
#endif

                //开始send
                //result = send(tunnel_socket->sock, send_buffer_ptr, send_length, lfrp_send_flags);
                int send_offset = 0;
                result = send(tunnel_socket->sock, send_buffer_ptr + send_offset, send_length - send_offset, lfrp_send_flags);
                while ((result > 0 && result < send_length - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
                { // 缓冲区堵塞等一下重发
                    if (result > 0 && result < send_length - send_offset)
                    {
                        lfrp_print_error("%s Svr %s,%d: send to Server err size %d send %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, send_length, result);
                        send_offset += result;
                    }
                    else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                    {
                        lfrp_print_error("%s Svr %s,%d: send to Server err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, send_length);
                        lfrp_sleep(1);
                    }
                    result = send(tunnel_socket->sock, send_buffer_ptr + send_offset, send_length - send_offset, lfrp_send_flags);
                }
                //record_socket_data(record_type_tun_send, tunnel_socket->sock, send_buffer_ptr, send_length);
#ifdef lfrp_use_aes
                delete[] send_buffer_ptr;
#endif
                delete[] buf.buffer_ptr;
                buf.buffer_ptr = nullptr;
                buf.byte_length = 0;
                //事实上，这里可能会有result小于buffer_length的情况
                if (result == socket_error || result == 0)
                {
                    lfrp_print_error("%s Svr %s,%d: Tun SocketID %d disconnect because send err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());

                    // 通道失败，清掉所有业务侧连接
                    close_lfrp_socket(tunnel_socket);
                    for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
                    {
                        if (iter->second->sock != invalid_socket)
                        {
                            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because tun send err to disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                            close_lfrp_socket(iter->second);
                            delete iter->second;
                        }
                    }
                    map_svr.clear();
                    handler_result = -1;
                    break; // socket异常不发剩余数据
                }
            }
            tunnel_socket->send_queue.clear();
            tunnel_socket->event_flags = lfrp_op_read;
        }
    }

    socket_vector deleted_sockets;
    for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
    {
        lfrp_socket* socket_state = iter->second;
        if (socket_state->sock != invalid_socket)
        {
            if (socket_state->event_flags == lfrp_op_write)
            {
                for (int i = 0; i < socket_state->send_queue.size(); i++)
                {
                    send_buffer& buf = socket_state->send_queue[i];
                    if (buf.byte_length > lfrp_pack_size_data)
                    {
                        int type_code, payload_packet_length, socket_id, sequence;
                        get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
                        lfrp_print_info("%s Svr %s,%d: Server send socketID %d pack to Bussiness size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length - lfrp_pack_size_data, sequence);

                        //开始send
                        //result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data, buf.byte_length - lfrp_pack_size_data, lfrp_send_flags);
                        int send_offset = 0;
                        result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data + send_offset, buf.byte_length - lfrp_pack_size_data - send_offset, lfrp_send_flags);
                        while ((result > 0 && result < buf.byte_length - lfrp_pack_size_data - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
                        { // 缓冲区堵塞等一下重发
                            if (result > 0 && result < buf.byte_length - lfrp_pack_size_data - send_offset)
                            {
                                lfrp_print_error("%s Svr %s,%d: send to Server err size %d send %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length - lfrp_pack_size_data, result);
                                send_offset += result;
                            }
                            else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                            {
                                lfrp_print_error("%s Svr %s,%d: send to Server err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length - lfrp_pack_size_data);
                                lfrp_sleep(1);
                            }
                            result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data + send_offset, buf.byte_length - lfrp_pack_size_data - send_offset, lfrp_send_flags);
                        }
                        //record_socket_data(record_type_bus_send, tunnel_socket->sock, buf.buffer_ptr + lfrp_pack_size_data, buf.byte_length - lfrp_pack_size_data);
                        //事实上，这里可能会有result小于buffer_length的情况
                        if (result == socket_error || result == 0)
                        {
                            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock, result);
                            // 连接业务服务失败，需要通知client侧清掉这条连接
                            do_bus_socket_err(socket_state, tunnel_socket);
                            close_lfrp_socket(socket_state);
                            deleted_sockets.push_back(socket_state);
                            handler_result = -1;
                            break; // socket异常不发剩余数据
                        }
                    }
                    delete[] buf.buffer_ptr;
                    buf.buffer_ptr = nullptr;
                    buf.byte_length = 0;
                }
                socket_state->send_queue.clear();
                socket_state->event_flags = lfrp_op_read;
            }
        }
    }

    //删掉无效的连接
    for (int i = 0; i < deleted_sockets.size(); i++)
    {
        if (deleted_sockets[i])
        {
            for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
            {
                if (deleted_sockets[i] == iter->second)
                {
                    map_svr.erase(iter);
                    break;
                }
            }
            delete deleted_sockets[i];
        }
    }

    return handler_result;
}

void send_tun_login(lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    buf.buffer_ptr = new char[lfrp_pack_size_auth];
    buf.byte_length = lfrp_pack_size_auth;
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_auth_server;
    data_ptr[2] = lfrp_pack_size_auth;
    data_ptr[3] = active_config.service_number;
    tunnel_socket->send_queue.push_back(buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

int main_select()
{
    struct sockaddr_in client_service;
    int result = 0;
    lfrp_socket tunnel_endpoint;
    socket_map map_svr;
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
    while (true)
    {
        //循环判断是否有请求需要处理
        fd_set read_fd_set, write_fd_set;
        while (true)
        {
            socket_handle max_socket = 0;
            bool fds_set = false;
            FD_ZERO(&read_fd_set);
            FD_ZERO(&write_fd_set);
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
                        tunnel_endpoint.send_queue.push_back(buf);
                        tunnel_endpoint.event_flags = lfrp_op_write;
                    }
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
                // 通道连接失败要重连
                if (tunnel_endpoint.sock == invalid_socket && now_seconds - last_tunnel_seconds > 5)
                {
                    lfrp_print_error("%s Cli %s,%d: connect_socket %s:%d\n", get_current_time_string(), __FUNCTION__, __LINE__, active_config.tunnel_host.c_str(), active_config.tunnel_port);
                    if (connect_socket(tunnel_endpoint.sock, active_config.tunnel_host.c_str(), active_config.tunnel_port) != 0)
                    {
                        tunnel_endpoint.sock = invalid_socket;
                        printf("%s reconnect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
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

int run_server(const server_config& config)
{
    active_config = config;
    main_select();

    return 0;
}
