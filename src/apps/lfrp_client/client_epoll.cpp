#include "client_config.h"
#include "core/logging.h"
#include "io/packet_stream.h"
#include "io/sequence_state.h"
#include "io/epoll/epoll_loop.h"
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <thread>


namespace
{
void send_tun_login(lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    make_auth_packet(buf, packet_type_auth_visitor, tunnel_socket->service_number);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

socket_map* server_socket_maps = nullptr;
std::atomic<int> next_client_virtual_id(0);

void send_new_client_begin(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    send_buffer buf;
    buf.created_at_seconds = get_current_milliseconds();
    const int sequence = get_next_sequence(index, seq_client, socket_state->sock);
    make_data_begin_packet(buf, socket_state->socket_id, sequence);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

void do_bus_socket_err(int index, lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    if (!tunnel_socket || tunnel_socket->sock == invalid_socket)
    {
        return;
    }

    send_buffer buf;
    buf.created_at_seconds = get_current_milliseconds();
    int sequence = get_next_sequence(index, seq_client, socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    queue_wire_packet(*tunnel_socket, buf);
    fire_write_event(tunnel_socket->sock);
}

int get_client_service_number(lfrp_socket* socket_state)
{
    // Use the socket descriptor to select the service number for worker assignment. The tunnel still uses the virtual ID.
    return service_for_client_socket(socket_state->sock);
}
int get_client_thread_index(lfrp_socket* socket_state)
{
    // Select the worker by service number.
    return get_client_service_number(socket_state) % thread_count;
}
// Keep client_post_accept lightweight because it runs on the main thread. Queue its handoff before registering the socket with epoll.
int client_post_accept(lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
        return -1;

    //socket_state->socket_id = socket_state->sock;             // Assign the socket ID.
    socket_state->socket_id = next_client_virtual_id++;
    if (socket_state->socket_id == invalid_socket)
    { // Zero is reserved. Skip it when the ID counter wraps.
        socket_state->socket_id = next_client_virtual_id++;
    }
    socket_state->service_number = get_client_service_number(socket_state);
    // The handoff precedes epoll registration, so initialize the socket before any readiness notifications arrive.
    set_service_number(socket_state->sock, socket_state->service_number);
    lfrp_print_info("%s %s,%d: SocketID %d use VID %d ServiceNum %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, socket_state->socket_id, socket_state->service_number);
    fire_trans_event(socket_state->sock);
    return 0;
}

// The handoff handles tunnel authentication or client acceptance. It runs before any readiness notifications for an accepted socket.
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
    { // Handle a new tunnel connection.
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
    { // Finish accepting the client connection.
        // Register the local endpoint and enqueue DATA_BEGIN before the visitor's
        // first read can enqueue payload. The server uses it to open the upstream socket.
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

void close_service_connections(int index, int service_num, socket_map& connections)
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

void handle_tunnel_packet(int index, lfrp_socket* tunnel_socket, socket_map& map_local_svr, int service_num)
{
    // A worker can own several service links. Tunnel teardown closes the visitor
    // sockets for that service, while a data/end frame addresses one visitor ID.
    if (tunnel_socket->type_code == packet_type_data_end)
    { // Handle a client disconnect.
        socket_map::iterator iter = map_local_svr.find(tunnel_socket->socket_id);
        if (iter != map_local_svr.end())
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // Close the local connection when the service-side connection closes.
            close_business_socket(index, iter->second);
            delete iter->second;
            map_local_svr.erase(iter);
        }

        // Consume the end packet.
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
                if (epoll_move_send_packet(tunnel_socket, socket_state)) // The epoll tunnel multiplexes connections, so the socket ID can change with each packet.
                {
                    //socket_state->Op = lfrp_op_write;
                    fire_write_event(socket_state->sock);
                }
            }
        }
        else
        {
            // Tell the service to close the failed client connection. Use the packet's socket ID and sequence number zero.
            //do_bus_socket_err(index, socket_state, tunnel_socket);
            if (tunnel_socket->sock != invalid_socket)
            {
                send_buffer buf;
                buf.created_at_seconds = get_current_milliseconds();
                make_data_end_packet(buf, tunnel_socket->socket_id, 0);
                queue_wire_packet(*tunnel_socket, buf);
                //tunnel_socket->Op = lfrp_op_write;
                fire_write_event(tunnel_socket->sock);
            }

            // Consume the packet because there is no matching connection.
            drop_one_packet(tunnel_socket);
        }
    }
    else if (tunnel_socket->type_code == packet_type_tunnel_end)
    { // Close all associated connections when the server tunnel goes down. On a server failure, the tunnel already closes the visitor, so this message may never arrive.
        close_service_connections(index, service_num, map_local_svr);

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
    socket_map& map_local_svr = server_socket_maps[index];
    int sock = tunnel_socket->sock;
    lfrp_print_info("%s Cli %s,%d: Tun recv sock %d buf size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, count);
    record_socket_data(record_type_tun_recv, sock, buffer_ptr, count);
    int result = add_packet_recv_data(tunnel_socket, buffer_ptr, count);
    if (result <= 0)
    {
        lfrp_print_error("%s Cli %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
        close_lfrp_socket(tunnel_socket);
        delete tunnel_socket;
        set_socket_by_service_number(service_num, invalid_socket);
        // Close all client connections attached to the closed tunnel.
        close_service_connections(index, service_num, map_local_svr);

        // Request a tunnel reconnect.
        fire_connect_event(service_num);  // Retry a lost tunnel immediately. Apply a delay to subsequent attempts if the first retry fails.
        //add_delayed_reconnect(service_num);
        return;
    }

    while (tunnel_socket->buffered_length >= tunnel_socket->packet_length && tunnel_socket->packet_length > 0)
    {
        lfrp_print_info("%s Cli %s,%d: Tun recv sock %d socketID %d pack size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, tunnel_socket->socket_id, result, tunnel_socket->packet_sequence);
        handle_tunnel_packet(index, tunnel_socket, map_local_svr, service_num);
    }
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
    {
        read_tunnel_socket(index, socket_state, service_num, buffer_ptr, count);
        return 0;
    }

    lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
    if (tunnel_socket)
    {
        socket_state->last_receive_seconds = get_current_seconds();
        int sequence = get_next_sequence(index, seq_client, socket_state->sock);
        send_buffer packet;
        make_data_packet(packet, socket_state->socket_id, sequence, buffer_ptr, count);
        packet.created_at_seconds = get_current_milliseconds();
        queue_wire_packet(*tunnel_socket, packet);
        fire_write_event(tunnel_socket->sock);
    }
    return 0;
}

void write_tunnel_socket(int index, lfrp_socket* tunnel_socket, int service_num, socket_map& map_svr)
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

int client_write(int index, int sock)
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
    socket_map& map_svr = server_socket_maps[index];
    if (service_socket == sock)
    {
        write_tunnel_socket(index, socket_state, service_num, map_svr);
        return 0;
    }

    lfrp_socket* tunnel_socket = get_sock_from_instance_map(service_socket);
    if (tunnel_socket && !flush_epoll_send_queue(*socket_state, lfrp_pack_size_data))
    {
        do_bus_socket_err(index, socket_state, tunnel_socket);
        map_svr.erase(socket_state->socket_id);
        close_business_socket(index, socket_state);
        delete socket_state;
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
    { // Reconnect the tunnel after a disconnect.
        close_lfrp_socket(socket_state);
        delete socket_state;
        set_socket_by_service_number(service_num, invalid_socket);

        // Close all client connections attached to the closed tunnel.
        close_service_connections(index, service_num, map_svr);

        // Request a tunnel reconnect.
        //fire_connect_event(service_num);
        add_delayed_reconnect(service_num);
    }
    else
    { // Notify the service that the local connection closed.
        //lfrp_print_error("%s Cli %s,%d: Svr SocketID %d disconnect because send err %x wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
        // Tell the service to close the failed client connection.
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
        close_business_socket(index, socket_state);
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
} // namespace

int run_client(const client_config& config)
{
    int result = 0;
    epoll_init();
    configure_service_numbers(config.service_ranges);
    last_heartbeat_seconds = get_current_seconds();
    init_log("./lfrp_client.txt");
    // Initialize the epoll worker threads.
    set_bus_worker_callbacks(client_read, client_write, client_close, client_trans, client_post_accept, client_timer);
    init_worker_threads();
    server_socket_maps = new socket_map[thread_count];

    // Manage tunnel connections and reconnects for all service numbers.
    std::thread(connect_worker, config.tunnel_host, config.tunnel_port).detach();

    // Listen for local connections.
    socket_handle listening_socket = invalid_socket;
    result = epoll_listen_socket(epoll_fd, listening_socket, config.server_host.c_str(), config.server_port);
    if (result != 0)
    {
        return 1;
    };


    fire_connect_event(-1);
    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();
    return 0;
}
