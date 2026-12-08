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

// Tell the service to close the failed client connection.
void do_bus_socket_err(lfrp_socket* socket_state, lfrp_socket* tunnel_socket)
{
    if (!tunnel_socket || tunnel_socket->sock == invalid_socket)
    {
        return;
    }

    send_buffer buf;
    int sequence = get_next_sequence(seq_client, socket_state->sock);
    make_data_end_packet(buf, socket_state->socket_id, sequence);
    queue_wire_packet(*tunnel_socket, buf);
    tunnel_socket->event_flags = lfrp_op_write;
}

void handle_tunnel_packet(lfrp_socket* tunnel_socket, socket_map& map_local_svr)
{
    // The tunnel carries frames for many local visitors. Use each frame's ID to
    // select the accepted socket that should receive the payload or close notice.
    if (tunnel_socket->type_code == packet_type_data_end)
    { // Handle a client disconnect.
        socket_map::iterator iter = map_local_svr.find(tunnel_socket->socket_id);
        if (iter != map_local_svr.end())
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because Cli send DataEnd\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            // Close the local connection when the service-side connection closes.
            close_lfrp_socket(iter->second);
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
                if (move_send_packet(tunnel_socket, socket_state))
                {
                    socket_state->event_flags = lfrp_op_write;
                }
            }
        }
        else
        {
            // Tell the service to close the failed client connection. Use the packet's socket ID and sequence number zero.
            //do_bus_socket_err(socket_state, tunnel_socket);
            if (tunnel_socket->sock != invalid_socket)
            {
                send_buffer buf;
                make_data_end_packet(buf, tunnel_socket->socket_id, 0);
                queue_wire_packet(*tunnel_socket, buf);
                tunnel_socket->event_flags = lfrp_op_write;
            }

            // Consume the packet because there is no matching connection.
            drop_one_packet(tunnel_socket);
        }
    }
    else if (tunnel_socket->type_code == packet_type_tunnel_end)
    { // Close all associated connections when the server tunnel goes down. On a server failure, the tunnel already closes the visitor, so this message may never arrive.
        for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
        {
            close_lfrp_socket(iter->second);
            delete iter->second;
        }
        map_local_svr.clear();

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

int read_tunnel_socket(lfrp_socket* tunnel_socket, socket_map& map_local_svr)
{
    int result = lfrp_recv(tunnel_socket, record_type_tun_recv);
    if (result <= 0)
    {
        lfrp_print_error("%s Cli %s,%d: Tun SocketID %d disconnect because read err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, tunnel_socket->sock, result, get_last_socket_error());
        close_lfrp_socket(tunnel_socket);
        // Close all client connections attached to the closed tunnel.
        for (socket_map::iterator iter = map_local_svr.begin(); iter != map_local_svr.end(); iter++)
        {
            lfrp_print_error("%s Svr %s,%d: Svr SocketID %d disconnect because tun socket disconnect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second->sock);
            close_lfrp_socket(iter->second);
            delete iter->second;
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
    // A visitor speaks plain TCP. Wrap each read with a connection ID and sequence
    // before adding it to the shared tunnel's send queue.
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
    // One thread owns the listener, the tunnel, and every accepted socket.
    // Rebuild the descriptor sets each time because select replaces them with ready subsets.
    int result = 0;
    lfrp_socket tunnel_endpoint;
    socket_map map_svr;    // Connections forwarded to the upstream service.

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
        // Poll for events to process.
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
                // Wait for socket readiness. This call can block.
                result = wait_select(max_socket, &read_fd_set, &write_fd_set, NULL, &timeval_select);
                if (result == 0)
                {
                    unsigned int now_seconds = get_current_seconds();
                    if (tunnel_endpoint.sock != invalid_socket && now_seconds - last_heartbeat_seconds > 10)
                    { // Send a heartbeat every ten seconds.
                        last_heartbeat_seconds = now_seconds;
                        send_buffer buf;
                        make_heartbeat_packet(buf);
                        queue_wire_packet(tunnel_endpoint, buf);
                        tunnel_endpoint.event_flags = lfrp_op_write;
                    }
                }

                if (FD_ISSET(listening_socket, &read_fd_set))
                {
                    // The listener is ready, so accept returns immediately. Enforce the connection limit here.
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

                // Check which sockets are ready for reading or writing.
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
                // Yield the CPU while idle.
                if (!fds_set)
                {
                    lfrp_sleep(1);
                }

                unsigned int now_seconds = get_current_seconds();
                // Space out tunnel reconnect attempts after a connection failure.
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
                        tunnel_endpoint.clear_buffer();  //  A bind in TIME_WAIT can reach this path before any data is sent. Clear queued authentication packets before a later retry succeeds.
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
    // Listen for local connections.
    socket_handle listening_socket = invalid_socket;
    result = listen_socket(listening_socket, config.server_host.c_str(), config.server_port);
    if (result != 0)
    {
        return 1;
    };


    main_select(listening_socket);
    return 0;
}
