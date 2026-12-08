#include "client_config.h"
#include "global.h"
#include "aes.h"
#include "io/select/select_loop.h"
#include <algorithm>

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
        tunnel_socket->send_queue.push_back(buf);
        tunnel_socket->event_flags = lfrp_op_write;
    }
}

int process_read(lfrp_socket* tunnel_socket, socket_map& map_local_svr, fd_set& read_fd_set)
{
    int handler_result = 0;
    if (FD_ISSET(tunnel_socket->sock, &read_fd_set))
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
            handler_result = -1;
        }
        else
        {
            // 包收完全了
            while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
            {
                lfrp_print_info("%s Cli %s,%d: Tun recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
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
                            tunnel_socket->send_queue.push_back(buf);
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
        }
    }

    socket_vector deleted_sockets;
    for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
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
                    int last_socket_error = get_last_socket_error();
                    // todo，错误码未测试
                    //if (result == socket_error && (last_socket_error == EAGAIN || last_socket_error == EWOULDBLOCK || last_socket_error == WSAEWOULDBLOCK || last_socket_error == EINTR))
                    //{ //没有数据
                    //    continue;
                    //}
                    lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because read err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, last_socket_error);
                    // 客户侧连接失败，需要通知服务侧清掉这条连接
                    do_bus_socket_err(socket_state, tunnel_socket);
                    close_lfrp_socket(socket_state);
                    deleted_sockets.push_back(socket_state);
                    handler_result = -1;
                }
                else if (result > 0)
                {
                    //record_socket_data(record_type_bus_recv, socket_state->sock, Buffer, result);
                    socket_state->last_receive_seconds = get_current_seconds();
                    int sequence = get_next_sequence(seq_client, socket_state->sock);
                    lfrp_print_info("%s Cli %s,%d: Svr socketID %d recv pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, sequence);

                    send_buffer buf;
                    buf.buffer_ptr = new char[lfrp_pack_size_data + result];
                    buf.byte_length = lfrp_pack_size_data + result;
                    int* data_ptr = (int*)buf.buffer_ptr;
                    data_ptr[0] = lfrp_magic_number;
                    data_ptr[1] = packet_type_data;
                    data_ptr[2] = buf.byte_length;
                    data_ptr[3] = socket_state->sock;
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
            for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
            {
                if (deleted_sockets[i] == iter->second)
                {
                    map_local_svr.erase(iter);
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
                lfrp_print_info("%s Cli %s,%d: Tun send socketID %d pack to TunServer size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length, sequence);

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
                        lfrp_print_error("%s Cli %s,%d: send to Tun err size %d send %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, send_length, result);
                        send_offset += result;
                    }
                    else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                    {
                        lfrp_print_error("%s Cli %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, send_length);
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
                    lfrp_print_error("%s Cli %s,%d: Tun SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result);
                    // Server关闭了
                    close_lfrp_socket(tunnel_socket);
                    // 通道关闭，所有客户侧连接清掉
                    for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
                    {
                        if (iter->second->sock != invalid_socket)
                        {
                            lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because tun socket disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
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
                        lfrp_print_info("%s Cli %s,%d: Svr send socketID %d pack to User size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length - lfrp_pack_size_data, sequence);

                        //开始send
                        //result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data, buf.byte_length - lfrp_pack_size_data, lfrp_send_flags);
                        int send_offset = 0;
                        result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data + send_offset, buf.byte_length - lfrp_pack_size_data - send_offset, lfrp_send_flags);
                        while ((result > 0 && result < buf.byte_length - lfrp_pack_size_data - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
                        { // 缓冲区堵塞等一下重发
                            if (result > 0 && result < buf.byte_length - lfrp_pack_size_data - send_offset)
                            {
                                lfrp_print_error("%s Cli %s,%d: send to User err size %d send %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length - lfrp_pack_size_data, result);
                                send_offset += result;
                            }
                            else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                            {
                                lfrp_print_error("%s Cli %s,%d: send to User err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length - lfrp_pack_size_data);
                                lfrp_sleep(1);
                            }
                            result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data + send_offset, buf.byte_length - lfrp_pack_size_data - send_offset, lfrp_send_flags);
                        }
                        //record_socket_data(record_type_bus_send, socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data, buf.byte_length - lfrp_pack_size_data);
                        //事实上，这里可能会有result小于buffer_length的情况
                        if (result == socket_error || result == 0)
                        {
                            lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because send err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
                            // 客户侧连接失败，需要通知服务侧清掉这条连接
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
    data_ptr[1] = packet_type_auth_visitor;
    data_ptr[2] = lfrp_pack_size_auth;
    data_ptr[3] = active_config.service_number;
    tunnel_socket->send_queue.push_back(buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

void send_new_client_begin(lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    buf.buffer_ptr = new char[lfrp_pack_size_data_beg];
    buf.byte_length = lfrp_pack_size_data_beg;
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_data_begin;
    data_ptr[2] = lfrp_pack_size_data_beg;
    data_ptr[3] = socket_state->sock;
    data_ptr[4] = get_next_sequence(seq_client, socket_state->sock);
    tunnel_socket->send_queue.push_back(buf);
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
                        tunnel_endpoint.send_queue.push_back(buf);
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
