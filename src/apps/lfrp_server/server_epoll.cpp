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
typedef std::map<int64_t, lfrp_socket*> worker_socket_map;         // Business connections are keyed by service number and socket ID.
worker_socket_map* server_socket_maps = nullptr;   // Each worker owns its assigned service numbers. Clients need distinct service numbers to keep each service-number and socket-ID pair unique.

// Tell the client to close the connection when the upstream connection fails.
void do_bus_socket_err(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    if (!tunnel_socket || tunnel_socket->sock == invalid_socket)
    {
        return;
    }

    send_buffer buf;
    int sequence = get_next_sequence(index, seq_server, socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    queue_wire_packet(*tunnel_socket, buf);
    fire_write_event(tunnel_socket->sock);
}

int server_trans(int index, int sock, lfrp_socket* socket_state)
{ // Authenticate the tunnel after the worker handoff.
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
    // Handle a new tunnel connection.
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

void close_service_connections(int index, int service_num, worker_socket_map& connections)
{
    for (auto iter = connections.begin(); iter != connections.end();)
    {
        lfrp_socket* socket_state = iter->second;
        if (socket_state->service_number != service_num)
        {
            ++iter;
            continue;
        }

        close_business_socket(index, socket_state);
        delete socket_state;
        iter = connections.erase(iter);
    }
}

void handle_tunnel_packet(int index, lfrp_socket* tunnel_socket, worker_socket_map& map_business_svr, int service_num)
{
    // Use the service number and virtual connection ID together. One worker can
    // own multiple services, each with an independent set of upstream sockets.
    if (tunnel_socket->type_code == packet_type_data_begin)
    {
        lfrp_socket* socket_state = new lfrp_socket;
        socket_state->socket_id = tunnel_socket->socket_id;
        socket_state->service_number = tunnel_socket->service_number;
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because the same sockeID send DataBeg\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // The visitor reused a socket ID that still has an upstream connection here.
            close_business_socket(index, iter->second);
            delete iter->second;
            map_business_svr.erase(iter);
        }

        // Open an upstream connection for the new visitor connection.
        if (pre_connect_socket(socket_state->sock, active_config.server_host.c_str(), active_config.server_port) != 0)
        {
            printf("%s connect() Svr Failed: %d\n", get_current_time_string(), get_last_socket_error());
            // Tell the client to close the connection when the upstream connection fails.
            do_bus_socket_err(index, socket_state, tunnel_socket);
            //fire_write_event(tunnel_socket->sock);
            delete socket_state;
        }
        else
        {
            lfrp_print_info("%s %s,%d: server_read connect SocketID %d ServiceNumber %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, socket_state->service_number);
            // Add the socket to the connection state first.
            add_sock_to_instance_map(socket_state->sock, socket_state);    // Publish the socket state before server_write can run.
            set_service_number(socket_state->sock, service_num);
            map_business_svr.insert(std::make_pair(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id), socket_state));

            // Start the connection.
            int result = process_connect_socket(socket_state->sock, active_config.server_host.c_str(), active_config.server_port);
            result = epoll_post_connect_socket(epoll_fd, socket_state->sock, active_config.server_host.c_str(), active_config.server_port, result);
            if (result < 0)
            {
                map_business_svr.erase(map_business_svr.find(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id)));
                close_business_socket(index, socket_state);
                delete socket_state;
            }
        }

        // Consume the start packet.
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code == packet_type_data_end)
    { // Handle a client disconnect.
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            lfrp_print_info("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // Close the corresponding upstream connection when the visitor disconnects.
            close_business_socket(index, iter->second);
            delete iter->second;
            map_business_svr.erase(iter);
        }

        // Consume the end packet.
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code > packet_type_data_begin && tunnel_socket->type_code <= packet_type_data_end)
    {
        worker_socket_map::iterator iter = map_business_svr.find(lfrp_make_socket_map_key(tunnel_socket->service_number, tunnel_socket->socket_id));
        if (iter != map_business_svr.end())
        {
            if (epoll_move_send_packet(tunnel_socket, iter->second)) // The epoll tunnel multiplexes connections, so the socket ID can change with each packet.
            {
                //iter->second->Op = lfrp_op_write;
                // TODO: The upstream connect may still be pending. Track that state until epoll reports write readiness.
                fire_write_event(iter->second->sock);
            }
        }
        else
        {
            // TODO: Check whether an upstream disconnect or a failed connect can leave this path spinning.
            // The start packet creates the socket state before data packets arrive, even while the upstream connect is pending.
            // After the upstream connection closes, discard late visitor packets and report the error.
            lfrp_print_error("%s Svr %s,%d: Tun recv socketID %d Data, but can't find BusSvr\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->socket_id);
            // Consume the packet for the invalid connection so the loop can advance.
            drop_one_packet(tunnel_socket);
        }
    }
    else if (tunnel_socket->type_code == packet_type_tunnel_end)
    { // Close every associated upstream connection when the client tunnel goes down.
        close_service_connections(index, service_num, map_business_svr);

        // Consume the end packet.
        drop_one_packet(tunnel_socket);
    }
    else if (tunnel_socket->type_code == packet_type_heartbeat)
    { // Handle a heartbeat.
        // Consume the packet.
        drop_one_packet(tunnel_socket);
    }
    else
    { // Handle an unknown packet type.
        lfrp_print_error("%s Svr %s,%d: receive illeage packe type %d size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->type_code, tunnel_socket->packet_length);
        drop_one_packet(tunnel_socket);
    }
}

void read_tunnel_socket(int index, lfrp_socket* tunnel_socket, int service_num, char* buffer_ptr, int count)
{
    // The stream decoder retains partial AES frames between callbacks. Dispatch
    // complete frames in order so DATA_BEGIN can create state before DATA needs it.
    worker_socket_map& map_business_svr = server_socket_maps[index];
    int result = add_packet_recv_data(tunnel_socket, buffer_ptr, count);
    if (result <= 0)
    {
        lfrp_print_error("%s Svr %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
        close_lfrp_socket(tunnel_socket);
        delete tunnel_socket;
        set_socket_by_service_number(service_num, invalid_socket);
        // Close all upstream connections attached to the closed tunnel.
        close_service_connections(index, service_num, map_business_svr);

        // Request a tunnel reconnect.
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

void write_tunnel_socket(int index, lfrp_socket* tunnel_socket, int service_num, worker_socket_map& map_svr)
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
    close_service_connections(index, service_num, map_svr);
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
        write_tunnel_socket(index, socket_state, service_num, map_svr);
        return 0;
    }

    lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
    if (tunnel_socket && !flush_epoll_send_queue(*socket_state, lfrp_pack_size_data))
    {
        do_bus_socket_err(index, socket_state, tunnel_socket);
        map_svr.erase(lfrp_make_socket_map_key(socket_state->service_number, socket_state->socket_id));
        close_business_socket(index, socket_state);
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
    { // Reconnect the tunnel after a disconnect.
        close_lfrp_socket(socket_state);
        delete socket_state;
        set_socket_by_service_number(service_num, invalid_socket);
        close_service_connections(index, service_num, map_svr);

        // Request a tunnel reconnect.
        //fire_connect_event(service_num);
        add_delayed_reconnect(service_num);
    }
    else
    { // Notify the client that the upstream connection closed.
        // Tell the client to close the connection when the upstream connection fails.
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
        close_business_socket(index, socket_state);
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
    // Initialize the epoll worker threads.
    set_bus_worker_callbacks(server_read, server_write, server_close, server_trans, nullptr, server_timer);
    init_worker_threads();
    server_socket_maps = new worker_socket_map[thread_count];

    // Manage tunnel connections and reconnects for all service numbers.
    std::thread(connect_worker, config.tunnel_host, config.tunnel_port).detach();

    socket_handle listening_socket = invalid_socket;
    fire_connect_event(-1);
    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();

    return 0;
}
