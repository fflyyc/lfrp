#include "tunnel_config.h"
#include "global.h"
#include "aes.h"
#include "io/epoll/epoll_loop.h"

namespace
{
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

socket_pair_map* socket_pair_maps = nullptr;    // 提供服务和访问者对数组，一个工作线程使用一个Map

// only_delete控制是否Close
void delete_socket_pair(socket_pair_map& map_socket_pair, int service_num, bool only_delete)
{
    socket_pair pair;
    pair.server_side = pair.visitor_side = nullptr;
    socket_pair_iterator iter = map_socket_pair.find(service_num);
    if (iter != map_socket_pair.end())
    {  // 业务Number有在用，因为整对关掉，不需要通知，Server和Vistor两端断开会清理
        pair = iter->second;
        map_socket_pair.erase(iter);
    }
    if (pair.server_side)
    {
        if (!only_delete)
        {
            close_lfrp_socket(pair.server_side);
        }
        delete pair.server_side;
    }
    if (pair.visitor_side)
    {
        if (!only_delete)
        {
            close_lfrp_socket(pair.visitor_side);
        }
        delete pair.visitor_side;
    }
}

int process_first_read_packet(int index, int sock, lfrp_socket* socket_state)
{
    if (socket_state->type_code == packet_type_auth_server)
    {
        lfrp_print_info("%s Tun %s,%d: process_first_read_packet SocketID %d ServiceNumber %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, socket_state->service_number);
        delete_socket_pair(socket_pair_maps[index], socket_state->service_number, false);

        socket_pair pair;
        pair.server_side = socket_state;
        pair.visitor_side = nullptr;
        socket_pair_maps[index].insert(std::make_pair(socket_state->service_number, pair));

        // 取掉认证包
        char* buffer_ptr = new char[socket_state->packet_length];
        fetch_one_packet(socket_state, buffer_ptr);
        delete[] buffer_ptr;
    }
    else if (socket_state->type_code == packet_type_auth_visitor)
    {
        socket_pair_iterator iter = socket_pair_maps[index].find(socket_state->service_number);
        if (iter == socket_pair_maps[index].end())
        {
            lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because no server number find\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
            // 没有服务，失败
            close_lfrp_socket(socket_state);
            delete socket_state;
            return -1;
        }
        else if (iter->second.server_side)
        {
            if (iter->second.visitor_side)
            { // 删除之前的Vistor，并通知业务
                lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because new Vistor connect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second.visitor_side->sock);
                close_visitor_socket(iter->second);
                fire_write_event(iter->second.server_side->sock);
            }
            iter->second.visitor_side = socket_state;

            // 取掉认证包
            char* buffer_ptr = new char[socket_state->packet_length];
            fetch_one_packet(socket_state, buffer_ptr);
            delete[] buffer_ptr;
        }
    }
    else // if (socket_state->type_code == packet_type_data)
    {
        lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because first pack type is not auth type\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
        // 第一个包必须认证，否则断开
        close_lfrp_socket(socket_state);
        delete socket_state;
        return -1;
    }
    return 0;
}

// 仅处理已读取的数据
int tunnel_process_first_read(int index, int sock, lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
    {
        socket_state = get_sock_from_instance_map(sock);
    }
    if (socket_state == nullptr)
    {
        lfrp_print_error("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    // 处理第一个认证包
    if (process_first_read_packet(index, sock, socket_state) < 0)
    { // 解析第一个包失败，不再往下转包
        return -1;
    }

    socket_pair_map::iterator iter = socket_pair_maps[index].find(socket_state->service_number);
    if (iter == socket_pair_maps[index].end())
    {
        lfrp_print_error("%s Tun %s,%d: SocketID %d cant find nServiceNumber\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return -1;
    }

    socket_pair& pair = iter->second;
    if (pair.server_side && pair.server_side->sock == sock)
    {
#ifdef lfrp_use_aes
        if (pair.visitor_side && move_send_aes_packet(pair.server_side, pair.visitor_side))
        {
            lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
            //pair.visitor_side->Op = lfrp_op_write;
            fire_write_event(pair.visitor_side->sock);
        }
#else
        // 包收完全了
        if (pair.server_side->buffered_length >= pair.server_side->packet_length && pair.server_side->packet_length > 0)
        {
            lfrp_print_info("%s Tun %s,%d: Server recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.server_side->socket_id, pair.server_side->packet_length, pair.server_side->packet_sequence);
            if (move_send_packet(pair.server_side, pair.visitor_side))
            {
                lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
                //pair.visitor_side->Op = lfrp_op_write;
                fire_write_event(pair.visitor_side->sock);
            }
        }
#endif
    }
    else if (pair.visitor_side && pair.visitor_side->sock == sock)
    {
#ifdef lfrp_use_aes
        if (pair.server_side && move_send_aes_packet(pair.visitor_side, pair.server_side))
        {
            lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
            //pair.server_side->Op = lfrp_op_write;
            fire_write_event(pair.server_side->sock);
        }
#else
        // 包收完全了
        if (pair.visitor_side->buffered_length >= pair.visitor_side->packet_length && pair.visitor_side->packet_length > 0)
        {
            lfrp_print_info("%s Tun %s,%d: Vistor socketID %d recv pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->socket_id, pair.visitor_side->packet_length, pair.visitor_side->packet_sequence);
            if (move_send_packet(pair.visitor_side, pair.server_side))
            {
                lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
                //pair.server_side->Op = lfrp_op_write;
                fire_write_event(pair.server_side->sock);
            }
        }
#endif
    }
    return 0;
}

int tunnel_read(int index, int sock, char* buffer_ptr, int count)
{
    // 类似上面的process_read区分业务处理
    int service_num = get_service_number(sock);
    int thread_index = service_num == -1 ? get_thread_index_by_num(sock) : get_thread_index_by_num(service_num);
    std::vector<int> deleted_pairs;
    if (service_num != -1)
    {
        socket_pair_map::iterator iter = socket_pair_maps[index].find(service_num);
        socket_pair& pair = iter->second;
        if (pair.server_side && pair.server_side->sock == sock)
        {
#ifdef lfrp_use_aes
            int result = add_tunnel_aes_recv_data(pair.server_side, buffer_ptr, count);
#else
            int result = add_aes_recv_data(pair.server_side, buffer_ptr, count);
#endif
            if (result <= 0)
            {
                // ServerTun断开，成对关掉，不需要通知，Server和Vistor两端断开会清理
                close_server_socket(pair);
                delete_socket_pair(socket_pair_maps[index], service_num,true);
            }
            else
            {
#ifdef lfrp_use_aes
                if (pair.visitor_side && move_send_aes_packet(pair.server_side, pair.visitor_side))
                {
                    lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    //pair.visitor_side->Op = lfrp_op_write;
                    fire_write_event(pair.visitor_side->sock);
                }
#else
                // 包收完全了
                if (pair.server_side->buffered_length >= pair.server_side->packet_length && pair.server_side->packet_length > 0)
                {
                    lfrp_print_info("%s Tun %s,%d: Server recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.server_side->socket_id, result, pair.server_side->packet_sequence);
                    if (move_send_packet(pair.server_side, pair.visitor_side))
                    {
                        lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
                        //pair.visitor_side->Op = lfrp_op_write;
                        fire_write_event(pair.visitor_side->sock);
                    }
                }
#endif
            }
        }
        else if (pair.visitor_side && pair.visitor_side->sock == sock)
        {
#ifdef lfrp_use_aes
            int result = add_tunnel_aes_recv_data(pair.visitor_side, buffer_ptr, count);
#else
            int result = add_aes_recv_data(pair.visitor_side, buffer_ptr, count);
#endif
            if (result <= 0)
            {
                lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->sock, result, get_last_socket_error());
                close_visitor_socket(pair);
            }
            else
            {
#ifdef lfrp_use_aes
                if (pair.server_side && move_send_aes_packet(pair.visitor_side, pair.server_side))
                {
                    lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    //pair.server_side->Op = lfrp_op_write;
                    fire_write_event(pair.server_side->sock);
                }
#else
                // 包收完全了
                if (pair.visitor_side->buffered_length >= pair.visitor_side->packet_length && pair.visitor_side->packet_length > 0)
                {
                    lfrp_print_info("%s Tun %s,%d: Vistor socketID %d recv pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->socket_id, result, pair.visitor_side->packet_sequence);
                    if (move_send_packet(pair.visitor_side, pair.server_side))
                    {
                        lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
                        //pair.server_side->Op = lfrp_op_write;
                        fire_write_event(pair.server_side->sock);
                    }
                }
#endif
            }
        }
    }
    else
    { // 新请求？比如vistor被Server断开删除了仍收到读消息怎么办？按照第一个包解析非法退出？
        lfrp_socket* socket_state = get_sock_from_instance_map(sock); // todo, 实例放工作线程建立可以减少阻塞，但是要管理新连接不发请求的关掉，避免攻击
        if (socket_state == nullptr)
        {
            lfrp_print_error("%s Tun %s,%d: new SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
            return 0;
        }

#ifdef lfrp_use_aes
        int result = add_tunnel_aes_recv_data(socket_state, buffer_ptr, count);
#else
        int result = add_aes_recv_data(socket_state, buffer_ptr, count);
#endif
        if (result <= 0)
        {
            lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
            // 新socket有问题，直接清除删掉
            close_lfrp_socket(socket_state);
            delete socket_state;
        }
        else
        {
            // 包收完全了
            if (socket_state->buffered_length >= socket_state->packet_length && socket_state->packet_length > 0 && socket_state->packet_length > 0)
            {
                lfrp_print_info("%s Tun %s,%d: new socket recv pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                // 新连接设置到对应的线程
                int thread_index = get_thread_index_by_num(socket_state->service_number);
                set_service_number(sock, socket_state->service_number);

                // 新连接如果线程不对应，需要转到对应线程处理
                if (thread_index != index)
                { // 已经收了包但不处理，等切换到SN线程再处理
                    fire_trans_event(sock);
                    return 0;
                }

                tunnel_process_first_read(index, sock, socket_state);
            }
        }
    }
    return 0;
}

int tunnel_write(int index, int sock)
{
    // 类似上面的process_read区分业务处理
    int result = 0;
    int service_num = get_service_number(sock);
    int thread_index = service_num == -1 ? get_thread_index_by_num(sock) : get_thread_index_by_num(service_num);
    if (thread_index != index)
    { // Socket可用会收到可读和可写，可读会trans，但第一个可写会进这里不匹配
        return 0;
    }
    std::vector<int> deleted_pairs;
    if (service_num != -1)
    {
        socket_pair_map::iterator iter = socket_pair_maps[index].find(service_num);
        if (iter != socket_pair_maps[index].end())
        {
            socket_pair& pair = iter->second;
            if (pair.server_side && pair.server_side->sock == sock)
            {
                bool error_code = false;
                for (int i = 0; i < pair.server_side->send_queue.size(); i++)
                {
                    send_buffer& buf = pair.server_side->send_queue[i];

                    // 调试日志
                    int type_code, payload_packet_length, socket_id, sequence;
#ifdef lfrp_use_aes
                    aes_cipher cipher;
                    packet_buffer decrypted_buffer;
                    decrypted_buffer.byte_length = 0;
                    //decrypted_buffer.buffer_ptr = (char*)cipher.decrypt(buf.buffer_ptr, buf.byte_length, decrypted_buffer.byte_length); // 调试时开启，否则靠下面的get_info_from_buffer初始化
                    get_info_from_buffer(decrypted_buffer, type_code, payload_packet_length, socket_id, sequence);
                    //delete[] decrypted_buffer.buffer_ptr; // 调试时开启，否则靠下面的get_info_from_buffer初始化
#else
                    get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
#endif
                    lfrp_print_info("%s Tun %s,%d: Server send socketID %d pack to BusServer size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_id, buf.byte_length, sequence);

                    //开始send
                    result = send(pair.server_side->sock, buf.buffer_ptr + buf.send_offset, buf.byte_length - buf.send_offset, lfrp_send_flags);
                    if (result > 0 && result < buf.byte_length - buf.send_offset)
                    { // 发送一半，等下次发剩余的
                        buf.send_offset += result;
                        error_code = true;
                        send_buffers& buffers = pair.server_side->send_queue;
                        delete_buffer_items(buffers, i);
                        break;
                    }
                    if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                    {
                        lfrp_print_error("%s Tun %s,%d: send to Server err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length);
                        // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
                        error_code = true;
                        send_buffers& buffers = pair.server_side->send_queue;
                        delete_buffer_items(buffers, i);
                        /*while (i > 0)
                        {
                            i--;
                            buffers.erase(buffers.begin());
                        }*/
                        break;
                    }
                    // 发送成功删掉数据内容
                    delete[] buf.buffer_ptr;
                    buf.buffer_ptr = nullptr;
                    buf.byte_length = 0;

                    if (result == socket_error || result == 0)
                    {
                        lfrp_print_error("%s Tun %s,%d: send to Server err %d to disconnect wsaerr %x", get_current_time_string(), __FUNCTION__, __LINE__, result, get_last_socket_error());
                        // ServerTun断开，成对关掉，不需要通知，Server和Vistor两端断开会清理
                        close_server_socket(pair);
                        delete_socket_pair(socket_pair_maps[index], service_num, true);

                        error_code = true;
                        break;  // socket异常不发剩余数据
                    }
                }
                if (!error_code)
                {
                    pair.server_side->send_queue.clear();
                    //pair.server_side->Op = lfrp_op_read;
                }
            }
            else if (pair.visitor_side && pair.visitor_side->sock == sock)
            {
                bool error_code = false;
                for (int i = 0; i < pair.visitor_side->send_queue.size(); i++)
                {
                    send_buffer& buf = pair.visitor_side->send_queue[i];

                    // 调试日志
                    int type_code, payload_packet_length, socket_id, sequence;
#ifdef lfrp_use_aes
                    aes_cipher cipher;
                    packet_buffer decrypted_buffer;
                    decrypted_buffer.byte_length = 0;
                    //decrypted_buffer.buffer_ptr = (char*)cipher.decrypt(buf.buffer_ptr, buf.byte_length, decrypted_buffer.byte_length); // 调试时开启，否则靠下面的get_info_from_buffer初始化
                    get_info_from_buffer(decrypted_buffer, type_code, payload_packet_length, socket_id, sequence);
                    //delete[] decrypted_buffer.buffer_ptr; // 调试时开启，否则靠下面的get_info_from_buffer初始化
#else
                    get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
#endif
                    lfrp_print_info("%s Tun %s,%d: Vistor send sock %d socketID %d pack to Client size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->sock, socket_id, buf.byte_length, sequence);

                    //开始send
                    result = send(pair.visitor_side->sock, buf.buffer_ptr + buf.send_offset, buf.byte_length - buf.send_offset, lfrp_send_flags);
                    if (result > 0 && result < buf.byte_length - buf.send_offset)
                    { // 发送一半，等下次发剩余的
                        buf.send_offset += result;
                        error_code = true;
                        send_buffers& buffers = pair.visitor_side->send_queue;
                        delete_buffer_items(buffers, i);
                        break;
                    }
                    if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                    {
                        lfrp_print_error("%s Tun %s,%d: send to Vistor err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length);
                        // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
                        error_code = true;
                        send_buffers& buffers = pair.visitor_side->send_queue;
                        delete_buffer_items(buffers, i);
                        /*while (i > 0)
                        {
                            i--;
                            buffers.erase(buffers.begin());
                        }*/
                        break;
                    }

                    // 跟上面"调试时开启"搭配，记录每个包信息，用于判断哪个包出问题
                    /*char buffer[256] = { 0 };
                    sprintf(buffer, "SocketID:%d,Seq:%d;byte_length:%d", socket_id, sequence, buf.byte_length);
                    record_socket_data(record_type_ctun_send, pair.visitor_side->sock, buffer, strlen(buffer));*/
                    // 记录发送内容用于调试
                    record_socket_data(record_type_ctun_send, pair.visitor_side->sock, buf.buffer_ptr, buf.byte_length);

                    delete[] buf.buffer_ptr;
                    buf.buffer_ptr = nullptr;
                    buf.byte_length = 0;

                    if (result == socket_error || result == 0)
                    {
                        lfrp_print_error("%s Tun %s,%d: send to Vistor err %d to disconnect wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, result, get_last_socket_error());
                        // 访问者关闭，发结束消息给Server
                        close_visitor_socket(pair);

                        error_code = true;
                        break; // socket异常不发剩余数据
                    }
                }
                if (!error_code)
                {
                    pair.visitor_side->send_queue.clear();
                    //pair.visitor_side->Op = lfrp_op_read;
                }
            }
        }
    }
    return result;
}

int tunnel_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_info("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    // 类似上面的process_read区分业务处理
    int result = 0;
    int service_num = get_service_number(sock);
    int thread_index = service_num == -1 ? get_thread_index_by_num(sock) : get_thread_index_by_num(service_num);
    if (thread_index != index)
    { // Socket可用会收到可读和可写，可读会trans，但第一个可写会进这里不匹配
        lfrp_print_error("%s Tun %s,%d: tunnel_close SocketID %d thread index %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, index);
        return 0;
    }

    if (service_num != -1)
    {
        socket_pair_map::iterator iter = socket_pair_maps[index].find(service_num);
        if (iter != socket_pair_maps[index].end())
        {
            socket_pair& pair = iter->second;
            if (pair.server_side && pair.server_side->sock == sock)
            {
                lfrp_print_error("%s Tun %s,%d: server socketID %d close\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
                // ServerTun断开，成对关掉，不需要通知，Server和Vistor两端断开会清理
                close_server_socket(pair);
                delete_socket_pair(socket_pair_maps[index], service_num, true);
                return 0;
            }
            else if (pair.visitor_side && pair.visitor_side->sock == sock)
            {
                lfrp_print_error("%s Tun %s,%d: cli socketID %d close\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
                // 访问者关闭，发结束消息给Server
                close_visitor_socket(pair);
                return 0;
            }
        }
    }

    lfrp_print_error("%s Tun %s,%d: can't find socketID %d", get_current_time_string(), __FUNCTION__, __LINE__, sock);
    close_socket_instance(index, sock);

    return -1;
}

int tunnel_timer()
{
    common_timer();
    return 0;
}
} // namespace

int run_tunnel(const tunnel_config& config)
{
    int result = 0;
    epoll_init();
    init_log("./lfrp_tunnel.txt");
    // 初始化epooll工作线程相关
    set_bus_worker_callbacks(tunnel_read, tunnel_write, tunnel_close, tunnel_process_first_read, nullptr, tunnel_timer);
    init_worker_threads();
    socket_pair_maps = new socket_pair_map[thread_count];

    // 监听端口
    socket_handle listening_socket = invalid_socket;
    result = epoll_listen_socket(epoll_fd, listening_socket, config.tunnel_bind_host.c_str(), config.port);
    if (result != 0)
    {
        return 1;
    };

    main_epoll(epoll_fd, listening_socket);
    exit_requested = true;
    return 0;
}
