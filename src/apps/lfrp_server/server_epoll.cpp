#include "server_config.h"
#include "core/logging.h"
#include "io/packet_stream.h"
#include "io/sequence_state.h"
#include "io/socket_connect.h"
#include "io/epoll/epoll_loop.h"
#include <cstdlib>
#include <cstring>
#include <thread>


namespace
{
server_config active_config;

void send_tun_login(lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    make_auth_packet(buf, packet_type_auth_server, tunnel_socket->service_number);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

// BusSvr
typedef std::map<int64_t, lfrp_socket*> worker_socket_map;         // 业务端点根据ServiceNumber + soketID管理多连接
worker_socket_map* server_socket_maps = nullptr;   // 按照工作线程数，落对应几个ServiceNumber的所有socket，其中要求不同Cli不能共用ServiceNumber，保证ServiceNumber + soketID唯一

// 业务服务连接失败，需要通知client侧清掉这条连接
void do_bus_socket_err(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    int sequence = get_next_sequence(index, seq_server, socket_state->sock);
    remove_sequence_key(socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    if (tunnel_socket && tunnel_socket->sock != invalid_socket)
    {
        queue_wire_packet(*tunnel_socket, buf);
        //tunnel_socket->Op = lfrp_op_write;
        fire_write_event(tunnel_socket->sock);
    }
}

int server_trans(int index, int sock, lfrp_socket* socket_state)
{ // 转换后用于通道登录
    if (socket_state == nullptr)
    {
        socket_state = get_sock_from_instance_map(sock);
    }
    if (socket_state == nullptr)
    {
        lfrp_print_error("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    lfrp_print_info("%s %s,%d: server_trans SocketID %d ServiceNum %d SNSock %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, service_num, service_socket);
    // 处理通道连接
    if (service_socket == sock)
    {
        socket_state->event_flags |= lfrp_op_trans;
        if (socket_state->event_flags & lfrp_op_write)
        {
            send_tun_login(socket_state);
            socket_state->event_flags = 0;
            fire_write_event(sock);
        }
    }

    return 0;
}

void handle_tunnel_packet(int index, lfrp_socket* tunnel_socket, worker_socket_map& map_business_svr, int service_num)
{
    if (tunnel_socket->type_code == packet_type_data_begin)
    {
        lfrp_socket* socket_state = new lfrp_socket;
        socket_state->socket_id = tunnel_socket->socket_id;
        socket_state->service_number = tunnel_socket->service_number;
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because the same sockeID send DataBeg\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // 相同Client侧SocketID还有业务连接，正常是客户端复用SocketID，而本服务未清除
            close_lfrp_socket(iter->second);
            delete iter->second;
            map_business_svr.erase(iter);
        }

        // 新的Client连接过来，配套一条连到业务服务
        if (pre_connect_socket(socket_state->sock, active_config.server_host.c_str(), active_config.server_port) != 0)
        {
            printf("%s connect() Svr Failed: %d\n", get_current_time_string(), get_last_socket_error());
            // 连接业务服务失败，需要通知client侧清掉这条连接
            do_bus_socket_err(index, socket_state, tunnel_socket);
            //fire_write_event(tunnel_socket->sock);
            delete socket_state;
        }
        else
        {
            lfrp_print_info("%s %s,%d: server_read connect SocketID %d ServiceNumber %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, socket_state->service_number);
            // 先把sock放到管理对象中
            add_sock_to_instance_map(socket_state->sock, socket_state);    // 添加到实例，这里务必比server_write先完成
            set_service_number(socket_state->sock, service_num);
            map_business_svr.insert(std::make_pair(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id), socket_state));

            // 实际连接
            int result = process_connect_socket(socket_state->sock, active_config.server_host.c_str(), active_config.server_port);
            result = epoll_post_connect_socket(epoll_fd, socket_state->sock, active_config.server_host.c_str(), active_config.server_port, result);
            if (result < 0)
            {
                map_business_svr.erase(map_business_svr.find(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id)));
                close_lfrp_socket(socket_state);
                delete socket_state;
            }
        }

        // 取掉起始包
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code == packet_type_data_end)
    { // 客户端断开
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            lfrp_print_info("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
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
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            if (epoll_move_send_packet(tunnel_socket, iter->second)) // Epoll复用Tun，收到的每个包tunnel_socket->socket_id可能变
            {
                //iter->second->Op = lfrp_op_write;
                // todo, 可能连接业务的connect还没完全，发送写事件可能写不进去，需要设置lfrp_socket状态，并区分Epoll触发的fire_write_event来清除
                fire_write_event(iter->second->sock);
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
        for (worker_socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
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

void read_tunnel_socket(int index, lfrp_socket* tunnel_socket, int service_num, char* buffer_ptr, int count)
{
    worker_socket_map& map_business_svr = server_socket_maps[index];
    int result = add_packet_recv_data(tunnel_socket, buffer_ptr, count);
    if (result <= 0)
    {
        lfrp_print_error("%s Svr %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
        close_lfrp_socket(tunnel_socket);
        // 通道关闭，所有业务服务连接清掉
        for (worker_socket_map::iterator iter = map_business_svr.begin(); iter != map_business_svr.end(); iter++)
        {
            if (iter->second->sock != invalid_socket)
            {
                lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because tun socket disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
                close_lfrp_socket(iter->second);
                delete iter->second;
            }
        }
        map_business_svr.clear();

        // 发送通道重连通知
        //fire_connect_event(service_num);
        add_delayed_reconnect(service_num);
        return;
    }

    while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
    {
        lfrp_print_info("%s Svr %s,%d: Tun recv socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
        handle_tunnel_packet(index, tunnel_socket, map_business_svr, service_num);
    }
}

int server_read(int index, int sock, char* buffer_ptr, int count)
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
    {
        read_tunnel_socket(index, socket_state, service_num, buffer_ptr, count);
        return 0;
    }

    lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
    if (tunnel_socket)
    {
        socket_state->last_receive_seconds = get_current_seconds();
        int sequence = get_next_sequence(index, seq_server, socket_state->sock);
        send_buffer packet;
        make_data_packet(packet, socket_state->socket_id, sequence, buffer_ptr, count);
        queue_wire_packet(*tunnel_socket, packet);
        fire_write_event(tunnel_socket->sock);
    }
    return 0;
}

void write_tunnel_socket(lfrp_socket* tunnel_socket, int service_num, worker_socket_map& map_svr)
{
    tunnel_socket->event_flags |= lfrp_op_write;
    if (tunnel_socket->event_flags & lfrp_op_trans)
    {
        send_tun_login(tunnel_socket);
        tunnel_socket->event_flags = 0;
        fire_write_event(tunnel_socket->sock);
        return;
    }

    if (flush_epoll_send_queue(*tunnel_socket))
    {
        return;
    }

    close_lfrp_socket(tunnel_socket);
    delete tunnel_socket;
    set_socket_by_service_number(service_num, invalid_socket);
    for (const auto& entry : map_svr)
    {
        if (entry.second->sock != invalid_socket)
        {
            close_lfrp_socket(entry.second);
            delete entry.second;
        }
    }
    map_svr.clear();
    add_delayed_reconnect(service_num);
}

int server_write(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        return 0;
    }

    int service_num = get_service_number(sock);
    if (service_num == -1 && get_thread_index_by_num(service_num) != index)
    {
        return 0;
    }

    int service_socket = get_socket_by_service_number(service_num);
    worker_socket_map& map_svr = server_socket_maps[index];
    if (service_socket == sock)
    {
        write_tunnel_socket(socket_state, service_num, map_svr);
        return 0;
    }

    lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
    if (tunnel_socket && !flush_epoll_send_queue(*socket_state, lfrp_pack_size_data))
    {
        do_bus_socket_err(index, socket_state, tunnel_socket);
        map_svr.erase(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id));
        close_lfrp_socket(socket_state);
        delete socket_state;
    }
    return 0;
}

int server_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_error("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    worker_socket_map& map_svr = server_socket_maps[index];
    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    if (service_socket == sock)
    { // 处理通道断开，需要重连
        close_lfrp_socket(socket_state);
        delete socket_state;
        set_socket_by_service_number(service_num, invalid_socket);

        // 发送通道重连通知
        //fire_connect_event(service_num);
        add_delayed_reconnect(service_num);
    }
    else
    { // 业务连接断开通知业务侧
        // 连接业务服务失败，需要通知client侧清掉这条连接
        lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
        if (tunnel_socket)
        {
            do_bus_socket_err(index, socket_state, tunnel_socket);
            //fire_write_event(tunnel_socket->sock);
        }
        worker_socket_map& map_svr = server_socket_maps[index];
        worker_socket_map::iterator iter = map_svr.find(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id));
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
int server_timer()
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
} // namespace

int run_server(const server_config& config)
{
    active_config = config;
    epoll_init();
    configure_service_numbers(config.service_ranges);
    last_heartbeat_seconds =  get_current_seconds();
    init_log("./lfrp_server.txt");
    // 初始化epooll工作线程相关
    set_bus_worker_callbacks(server_read, server_write, server_close, server_trans, nullptr, server_timer);
    init_worker_threads();
    server_socket_maps = new worker_socket_map[thread_count];

    // 负责所有ServiceNumber连接和重连通道
    std::thread(connect_worker, config.tunnel_host, config.tunnel_port).detach();

    socket_handle listening_socket = invalid_socket;
    fire_connect_event(-1);
    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();

    return 0;
}
