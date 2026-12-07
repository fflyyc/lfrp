// lfrp_client.cpp : 此文件包含 "main" 函数。程序执行将在此处开始并结束。
//

#include <iostream>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <vector>
#include "../global.h"
#include "../aes.h"
#include "../global_epoll.h"

#pragma comment(lib,"ws2_32.lib")

// 本地服务信息
std::string server_host = "127.0.0.1";
int server_port = 12345;
// 通道服务信息
std::string tunnel_host = "127.0.0.1";
int tunnel_port = 6868;
// Business服务编号
int service_number = 1;
// AES key
std::string aes_key = "asdf1234567890";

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
#ifdef lfrp_use_epoll
    data_ptr[3] = tunnel_socket->service_number;
#else
    data_ptr[3] = service_number;
#endif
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

    if (connect_socket(tunnel_endpoint.sock, tunnel_host.c_str(), tunnel_port) != 0)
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
                max_socket = max(max_socket, tunnel_endpoint.sock);
                fds_set = true;
            }
            for (socket_map::iterator iter = map_svr.begin(); iter != map_svr.end(); iter++)
            {
                lfrp_socket* socket_state = iter->second;
                if (socket_state && socket_state->sock != invalid_socket)
                {
                    lfrp_set_fds(socket_state, read_fd_set, write_fd_set);
                    max_socket = max(max_socket, socket_state->sock);
                    fds_set = true;
                }
            }

            if (fds_set)
            {
                timeval timeval_select = { 5, 0 };
                //这个操作会被阻塞
#ifdef _WIN32
                result = select(0, &read_fd_set, &write_fd_set, NULL, &timeval_select);
#else
                result = select(max_socket + 1, &read_fd_set, &write_fd_set, NULL, &timeval_select);
#endif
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
#ifdef _WIN32
                if (read_fd_set.fd_count > 0)
#endif
                {
                    result = process_read(&tunnel_endpoint, map_svr, read_fd_set);
                }
#ifdef _WIN32
                if (write_fd_set.fd_count > 0)
#endif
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
                    lfrp_print_error("%s Cli %s,%d: connect_socket %s:%d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_host.c_str(), tunnel_port);
                    if (connect_socket(tunnel_endpoint.sock, tunnel_host.c_str(), tunnel_port) != 0)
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

#ifdef lfrp_use_epoll
#include <atomic>
socket_map* server_socket_maps = nullptr;
std::atomic<int> next_client_virtual_id(0);

void send_new_client_begin(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    buf.buffer_ptr = new char[lfrp_pack_size_data_beg];
    buf.byte_length = lfrp_pack_size_data_beg;
    buf.created_at_seconds = get_current_milliseconds();
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_data_begin;
    data_ptr[2] = lfrp_pack_size_data_beg;
    data_ptr[3] = socket_state->socket_id;
    data_ptr[4] = get_next_sequence(index, seq_client, socket_state->sock);
    tunnel_socket->send_queue.push_back(buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

void do_bus_socket_err(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    buf.created_at_seconds = get_current_milliseconds();
    int sequence = get_next_sequence(seq_client, socket_state->sock);
    remove_sequence_key(index, socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    if (tunnel_socket && tunnel_socket->sock != invalid_socket)
    {
        tunnel_socket->send_queue.push_back(buf);
        //tunnel_socket->Op = lfrp_op_write;
        fire_write_event(tunnel_socket->sock);
    }
}

int get_client_service_number(lfrp_socket* socket_state)
{
    // 根据sock决定使用那个ServiceNumber，虽然通道使用VID，但这个是工作线程分配，不影响
    return service_numbers[abs(socket_state->sock) % service_numbers.size()];
}
int get_client_thread_index(lfrp_socket* socket_state)
{
    // 根据ServiceNumber决定ThreadIndex
    return get_client_service_number(socket_state) % thread_count;
}
// 注意client_post_accept是主线程调用，尽量简单；另外这个需要比EpollAdd早，可以在所有消息之前处理事件
int client_post_accept(lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
        return -1;

    //socket_state->socket_id = socket_state->sock;             // 设置socket_id
    socket_state->socket_id = next_client_virtual_id++;
    if (socket_state->socket_id == invalid_socket)
    { // 0是默认值，不使用，循环到了重新分配
        socket_state->socket_id = next_client_virtual_id++;
    }
    socket_state->service_number = get_client_service_number(socket_state);
    // 因为这个比EpollAdd早，所以socket可用的Fire肯定比这个晚，在Trans里做预处理
    set_service_number(socket_state->sock, socket_state->service_number);
    lfrp_print_info("%s %s,%d: SocketID %d use VID %d ServiceNum %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, socket_state->socket_id, socket_state->service_number);
    fire_trans_event(socket_state->sock);
    return 0;
}

// 转换用于通道登录或客户端Accept后处理(Accept后处理早于所有socket实际事件)
int client_trans(int index, int sock, lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
    {
        socket_state = get_sock_from_instance_map(sock);
    }
    if (socket_state == nullptr)
    {
        lfrp_print_error("%s %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    if (service_socket == sock)
    { // 处理通道连接
        socket_state->event_flags |= lfrp_op_trans;
        if (socket_state->event_flags | lfrp_op_write)
        {
            lfrp_print_info("%s Cli %s,%d: Tun socketID %d prepare to send_tun_login\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
            send_tun_login(socket_state);
            socket_state->event_flags = 0;
            fire_write_event(sock);
        }
    }
    else
    { // 处理PostAccept
        server_socket_maps[index].insert(std::make_pair(socket_state->socket_id, socket_state));

        int service_num = -1;
        if (socket_state)
        {
            service_num = socket_state->service_number; //  get_client_service_number(socket_state);
        }
        else
        {
            service_num = get_service_number(sock);
        }
        lfrp_print_info("%s %s,%d: SocketID %d ServiceNum %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->socket_id, service_num);
        int service_socket = get_socket_by_service_number(service_num);
        lfrp_socket* service_socket_state = get_sock_from_instance_map(service_socket);
        if (service_socket_state)
        {
            lfrp_print_info("%s %s,%d: SocketID %d send tun SocketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->socket_id, service_socket_state->sock);
            send_new_client_begin(index, socket_state, service_socket_state);
            fire_write_event(service_socket_state->sock);
        }
    }

    return 0;
}

int client_read(int index, int sock, char* buffer_ptr, int count)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_error("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    if (service_socket == sock)
    { // 处理通道连接
        lfrp_socket* tunnel_socket = socket_state;
        socket_map& map_local_svr = server_socket_maps[index];
        lfrp_print_info("%s Cli %s,%d: Tun recv sock %d buf size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, count);
        record_socket_data(record_type_tun_recv, sock, buffer_ptr, count);
        int result = add_aes_recv_data(tunnel_socket, buffer_ptr, count);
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

            // 发送通道重连通知
            fire_connect_event(service_num);  // 通道临时问题，需要马上重连，重连失败的才延迟
            //add_delayed_reconnect(service_num);
        }
        else
        {
            // 包收完全了
            while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
            {
                lfrp_print_info("%s Cli %s,%d: Tun recv sock %d socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
                if (tunnel_socket->type_code == packet_type_data_end)
                { // 客户端断开
                    socket_map::iterator iter = map_local_svr.find(tunnel_socket->socket_id);
                    if (iter != map_local_svr.end())
                    {
                        lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                        // 服务侧断开，也要同时断开业务侧连接
                        remove_sequence_key(index, iter->second->sock);  // 客户端断开，从map中删除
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
                            if (epoll_move_send_packet(tunnel_socket, socket_state)) // Epoll复用Tun，收到的每个包tunnel_socket->socket_id可能变
                            {
                                //socket_state->Op = lfrp_op_write;
                                fire_write_event(socket_state->sock);
                            }
                        }
                    }
                    else
                    {
                        // 客户侧连接失败，需要通知服务侧清掉这条连接，此时SocketID用包里的，seq为0
                        //do_bus_socket_err(index, socket_state, tunnel_socket);
                        send_buffer buf;
                        buf.created_at_seconds = get_current_milliseconds();
                        make_data_end_packet(buf, tunnel_socket->socket_id, 0);
                        if (tunnel_socket && tunnel_socket->sock != invalid_socket)
                        {
                            tunnel_socket->send_queue.push_back(buf);
                            //tunnel_socket->Op = lfrp_op_write;
                            fire_write_event(tunnel_socket->sock);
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
    else
    { // 业务连接收到数据
        lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
        if (tunnel_socket)
        {
            socket_state->last_receive_seconds = get_current_seconds();
            int sequence = get_next_sequence(index, seq_client, socket_state->sock);
            //lfrp_print_info("%s Cli %s,%d: Svr socketID %d recv pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, count, sequence);
            // todo, 注释掉下面的代码
            //std::string str(buffer_ptr, count);
            //lfrp_print_info("%s Cli %s,%d: Svr socketID %d recv pack size %d:%s seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->socket_id, count, str.c_str(), sequence);

            send_buffer buf;
            buf.buffer_ptr = new char[lfrp_pack_size_data + count];
            buf.byte_length = lfrp_pack_size_data + count;
            buf.created_at_seconds = get_current_milliseconds();
            int* data_ptr = (int*)buf.buffer_ptr;
            data_ptr[0] = lfrp_magic_number;
            data_ptr[1] = packet_type_data;
            data_ptr[2] = buf.byte_length;
            data_ptr[3] = socket_state->socket_id;
            data_ptr[4] = sequence;
            memcpy(buf.buffer_ptr + lfrp_pack_size_data, buffer_ptr, count);
            tunnel_socket->send_queue.push_back(buf);
            //tunnel_socket->Op = lfrp_op_write;

            // todo, 可能连接业务的connect还没完全，发送写事件导致Svr服务异常，需要Svr连接完成后发回到Cli置状态
            fire_write_event(tunnel_socket->sock);
        }
    }
    return 0;
}

int client_write(int index, int sock)
{
    lfrp_print_info("%s Cli %s,%d: socketID %d client_write\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);

    int result = 0;
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_info("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    int service_num = get_service_number(sock);
    if (service_num == -1)
    {
        int thread_index = get_thread_index_by_num(service_num);
        if (thread_index != index)
        { // Socket可用会收到可读和可写，可读会trans，但第一个可写会进这里不匹配
            return 0;
        }
    }

    int service_socket = get_socket_by_service_number(service_num);
    socket_map& map_svr = server_socket_maps[index];
    if (service_socket == sock)
    { // 处理通道连接
        socket_state->event_flags |= lfrp_op_write;
        if (socket_state->event_flags & lfrp_op_trans)
        {
            lfrp_print_info("%s Cli %s,%d: Tun socketID %d prepare to send_tun_login\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
            send_tun_login(socket_state);
            socket_state->event_flags = 0;
            fire_write_event(sock);
        }
        else
        {
            bool error_code = false;
            lfrp_socket* tunnel_socket = socket_state;
            for (int i = 0; i < tunnel_socket->send_queue.size(); i++)
            {
                send_buffer& buf = tunnel_socket->send_queue[i];

                int type_code, payload_packet_length, socket_id, sequence;
                get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
                lfrp_print_info("%s Cli %s,%d: Tun send socketID %d pack to TunServer size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length, sequence);

                // 判断所在socket是否正常，数据是否需要发送
                //lfrp_socket* socket_state = get_sock_from_instance_map(socket_id);
                //if (socket_state)
                //{ // 
                //    //uint64_t uTimeRange = buf.created_at_seconds - socket_state->created_at_seconds;
                //    //if (uTimeRange > 0x7FFFFFFF )
                //    //{ // buf创建时间比socket创建还要早（负数转成大正数），是复用socket导致，需要丢弃
                //    //    // todo, 下面注释改成INFO级别
                //    //    lfrp_print_error("%s Cli %s,%d: socketID %d resued\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id);
                //    //    delete[] buf.buffer_ptr;
                //    //    continue;
                //    //}
                //}
                //else
                //{ // 如果socket已经销毁，不需要发送
                //    delete[] buf.buffer_ptr;
                //    continue;
                //}

                // 发送前加密
                char* send_buffer_ptr = buf.buffer_ptr;
                int send_length = buf.byte_length;
#ifdef lfrp_use_aes
                aes_cipher cipher;
                send_buffer_ptr = (char*)cipher.encrypt(buf.buffer_ptr, buf.byte_length, send_length, true);
#endif
                //开始send
                result = send(tunnel_socket->sock, send_buffer_ptr + buf.send_offset, send_length - buf.send_offset, lfrp_send_flags);
                if (result > 0 && result < send_length - buf.send_offset)
                { // 发送一半，等下次发剩余的
                    buf.send_offset += result;
                    error_code = true;
                    send_buffers& buffers = tunnel_socket->send_queue;
                    delete_buffer_items(buffers, i);
                    break;
                }
                if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                { // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
                    lfrp_print_error("%s Cli %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, send_length);
                    error_code = true;
                    send_buffers& buffers = tunnel_socket->send_queue;
                    delete_buffer_items(buffers, i);
                    /*while (i > 0)
                    {
                        i--;
                        buffers.erase(buffers.begin());
                    }*/
                    break;
                }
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
                    delete tunnel_socket;
                    set_socket_by_service_number(service_num, invalid_socket);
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
                    error_code = true;

                    // 发送通道重连通知
                    //fire_connect_event(service_num);
                    add_delayed_reconnect(service_num);

                    break; // socket异常不发剩余数据
                }
            }
            if (!error_code)
            {
                tunnel_socket->send_queue.clear();
                //tunnel_socket->Op = lfrp_op_read;
            }
        }
    }
    else
    { // 写数据到业务客户端
        lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
        if (tunnel_socket)
        {
            bool error_code = false;
            for (int i = 0; i < socket_state->send_queue.size(); i++)
            {
                send_buffer& buf = socket_state->send_queue[i];
                if (buf.byte_length > lfrp_pack_size_data)
                {
                    int type_code, payload_packet_length, socket_id, sequence;
                    get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
                    lfrp_print_info("%s Cli %s,%d: Svr send socketID %d pack to User size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length - lfrp_pack_size_data, sequence);

                    //开始send
                    result = send(socket_state->sock, buf.buffer_ptr + lfrp_pack_size_data + buf.send_offset, buf.byte_length - lfrp_pack_size_data - buf.send_offset, lfrp_send_flags);
                    if (result > 0 && result < buf.byte_length - lfrp_pack_size_data - buf.send_offset)
                    { // 发送一半，等下次发剩余的
                        buf.send_offset += result;
                        error_code = true;
                        send_buffers& buffers = socket_state->send_queue;
                        delete_buffer_items(buffers, i);
                        break;
                    }
                    if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                    { // 缓冲区堵塞等一下重发
                        lfrp_print_error("%s Cli %s,%d: send to User err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length - lfrp_pack_size_data);
                        error_code = true;
                        send_buffers& buffers = socket_state->send_queue;
                        delete_buffer_items(buffers, i);
                        /*while (i > 0)
                        {
                            i--;
                            buffers.erase(buffers.begin());
                        }*/
                        break;
                    }
                    //事实上，这里可能会有result小于buffer_length的情况
                    if (result == socket_error || result == 0)
                    {
                        lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because send err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
                        // 客户侧连接失败，需要通知服务侧清掉这条连接
                        do_bus_socket_err(index, socket_state, tunnel_socket);
                        socket_map::iterator iter = map_svr.find(socket_state->socket_id);
                        if (iter != map_svr.end())
                        {
                            map_svr.erase(iter);
                        }
                        close_lfrp_socket(socket_state);
                        delete socket_state;
                        error_code = true;
                        break; // socket异常不发剩余数据
                    }
                }
                delete[] buf.buffer_ptr;
                buf.buffer_ptr = nullptr;
                buf.byte_length = 0;
            }
            if (!error_code)
            {
                socket_state->send_queue.clear();
                //socket_state->Op = lfrp_op_read;
            }
        }
    }
    return 0;
}

int client_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_info("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    socket_map& map_svr = server_socket_maps[index];
    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    if (service_socket == sock)
    { // 处理通道断开，需要重连
        close_lfrp_socket(socket_state);
        delete socket_state;
        set_socket_by_service_number(service_num, invalid_socket);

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

        // 发送通道重连通知
        //fire_connect_event(service_num);
        add_delayed_reconnect(service_num);
    }
    else
    { // 业务连接断开通知业务侧
        //lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because send err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
        // 客户侧连接失败，需要通知服务侧清掉这条连接
        lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
        if (tunnel_socket)
        {
            do_bus_socket_err(index, socket_state, tunnel_socket);
            //fire_write_event(tunnel_socket->sock);
        }
        socket_map& map_svr = server_socket_maps[index];
        socket_map::iterator iter = map_svr.find(socket_state->socket_id);
        if (iter != map_svr.end())
        {
            map_svr.erase(iter);
        }
        close_lfrp_socket(socket_state);
        delete socket_state;
    }

    return 0;
}

unsigned int last_heartbeat_seconds;
int client_timer()
{
    common_timer();

    unsigned int now_seconds = get_current_seconds();
    if (now_seconds - last_heartbeat_seconds > 10)
    {
        std::vector<int> service_sockets = get_active_service_sockets();
        for (std::vector<int>::iterator iter = service_sockets.begin(); iter != service_sockets.end(); iter++)
        {
            fire_heartbeat_event(*iter);
        }
    }

    return 0;
}
#endif

int main(int argc, char** argv)
{
    int result = 0;
    lfrp_print_error("%s Usage: 'lfrp_client -th tunHost -tp tunPort -sp LocalServerPort -sn ServiceNumber -k AESKey', default is 'lfrp_client -th %s -tp %d -sp %d -sn %d -k %s'\n", get_current_time_string(), tunnel_host.c_str(), tunnel_port, server_port, service_number, aes_key.c_str());
    int i = 0;
    for (i = 0; i < argc; i++)
    {
        if (strcmp(argv[i], "-th") == 0 && i + 1 <= argc)
        {
            i++;
            tunnel_host = argv[i];
        }
        else if (strcmp(argv[i], "-tp") == 0 && i + 1 <= argc)
        {
            i++;
            tunnel_port = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-sp") == 0 && i + 1 <= argc)
        {
            i++;
            server_port = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-k") == 0 && i + 1 <= argc)
        {
            i++;
            aes_key = argv[i];
        }
        else if (strcmp(argv[i], "-sn") == 0 && i + 1 <= argc)
        {
            i++;
            service_number = atoi(argv[i]);
        }
#ifdef lfrp_use_epoll
        else if (strcmp(argv[i], "-snr") == 0 && i + 1 <= argc)
        { // service number range，"1-4,7-8,13"
            i++;
            std::string service_ranges = argv[i];
            std::vector<std::string> range_groups = split_string(service_ranges, ',');
            for (size_t i = 0; i < range_groups.size(); i++)
            {
                std::vector<std::string> range_bounds = split_string(range_groups[i], '-');
                if (range_bounds.size() > 1)
                { // 只取前2个，且要前面小于后面
                    int service_range_start = atoi(range_bounds[0].c_str());
                    int service_range_end = atoi(range_bounds[1].c_str());
                    for (size_t k = service_range_start; k <= service_range_end; k++)
                    {
                        service_numbers.push_back(k);
                    }
                }
                else
                {
                    service_numbers.push_back(atoi(range_bounds[0].c_str()));
                }
            }
        }
#endif
    }
#ifdef lfrp_use_epoll
    // Epoll模式默认开4个ServiceNumber，注意不要开多个相同ServiceNumber的进程
    if (service_numbers.size() == 0)
    {
        for (size_t i = 0; i < lfrp_default_epoll_service_num; i++)
        {
            service_numbers.push_back(i);
        }
    }
#endif

    // 初始化AES密钥信息
    aes_cipher::initialize_global_key(aes_key.c_str());

    // 初始化socket
    init_socket();
    
    init_section("lfrp_client");
#ifdef lfrp_use_epoll
    last_heartbeat_seconds = get_current_seconds();
    init_log("./lfrp_client.txt");
    // 初始化epooll工作线程相关
    set_bus_worker_callbacks(client_read, client_write, client_close, client_trans, client_post_accept, client_timer);
    init_worker_threads();
    server_socket_maps = new socket_map[thread_count];

    // 负责所有ServiceNumber连接和重连通道
    std::thread* connection_thread = new std::thread(connect_worker, tunnel_host.c_str(), tunnel_port);
#endif

    // 监听端口
    socket_handle listening_socket = invalid_socket;
#ifdef lfrp_use_epoll
    result = epoll_listen_socket(epoll_fd, listening_socket, server_host.c_str(), server_port);
#else
    result = listen_socket(listening_socket, server_host.c_str(), server_port);
#endif
    if (result != 0)
    {
        return 1;
    };


#ifdef lfrp_use_epoll
    fire_connect_event(-1);
    main_epoll(epoll_fd, listening_socket);
    exit_requested = true;
#else
    main_select(listening_socket);
#endif
}
