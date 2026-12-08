#include "tunnel_config.h"
#include "core/logging.h"
#include "io/packet_stream.h"
#include "tunnel_connections.h"
#include "io/socket_connect.h"
#include "io/select/select_loop.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <thread>


namespace
{
socket_pair_map map_socket_pair;   // Pairs of service and visitor connections.
socket_vector sockets;          // New sockets waiting for authentication.

void delete_socket_pair_from_map(std::vector<int>& deleted_pairs, socket_pair_map& map_socket_pair)
{
    for (int i = 0; i < deleted_pairs.size(); i++)
    {
        socket_pair_iterator iter = map_socket_pair.find(deleted_pairs[i]);
        if (iter != map_socket_pair.end())
        {
            if (iter->second.server_side)
            {
                delete iter->second.server_side;
            }
            if (iter->second.visitor_side)
            {
                delete iter->second.visitor_side;
            }
            map_socket_pair.erase(iter);
        }
    }
    deleted_pairs.clear();
}

void read_active_pairs(socket_pair_map& map_socket_pair, fd_set& read_fd_set)
{
    // A pair represents two proxy links for one service. Forward frames between
    // those links without tracking the individual TCP sessions inside the frames.
    int result = 0;
    std::vector<int> deleted_pairs;
    // Read from the paired sockets.
    for (socket_pair_iterator iter = map_socket_pair.begin(); iter != map_socket_pair.end(); iter++)
    {
        socket_pair& pair = iter->second;
        // TODO: Moving a socket out of the vector handles its first header only. Buffered data packets still need to be processed.
        bool server_has_packet = (pair.server_side->buffered_length >= pair.server_side->packet_length && pair.server_side->packet_length > 0);
        if (pair.server_side && FD_ISSET(pair.server_side->sock, &read_fd_set))
        {
            int result = lfrp_tunnel_recv(pair.server_side, tunnel_receive_stage::forwarding);
            if (result <= 0)
            {
                lfrp_print_error("%s Tun %s,%d: Server SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.server_side->sock, result, get_last_socket_error());
                // Close both sockets when the server tunnel disconnects. Both endpoints clean up on disconnect.
                deleted_pairs.push_back(iter->first);
                close_server_socket(pair);
                continue;
            }
            else
            {
                if (pair.visitor_side && move_send_wire_packets(pair.server_side, pair.visitor_side))
                {
                    lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    pair.visitor_side->event_flags = lfrp_op_write;
                }
            }
        }

        // TODO: Moving a socket out of the vector handles its first header only. Buffered data packets still need to be processed.
        bool visitor_has_packet = (pair.server_side->buffered_length >= pair.server_side->packet_length && pair.server_side->packet_length > 0);
        if (pair.visitor_side && FD_ISSET(pair.visitor_side->sock, &read_fd_set))
        {
            int result = lfrp_tunnel_recv(pair.visitor_side, tunnel_receive_stage::forwarding);
            if (result <= 0)
            {
                lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->sock, result, get_last_socket_error());
                close_visitor_socket(pair);
            }
            else
            {
                if (pair.server_side && move_send_wire_packets(pair.visitor_side, pair.server_side))
                {
                    lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    pair.server_side->event_flags = lfrp_op_write;
                }
            }
        }
    }
    // Remove pairs with a disconnected server tunnel.
    delete_socket_pair_from_map(deleted_pairs, map_socket_pair);
}

void read_pending_connections(socket_pair_map& map_socket_pair, fd_set& read_fd_set)
{
    // An accepted TCP socket begins in the pending list. Only a complete role
    // registration identifies its service number and lets the relay place it in a pair.
    socket_vector deleted_sockets;
    socket_vector removed_sockets;
    // Handle newly accepted connections.
    for (int i = 0; i < sockets.size(); i++)
    {
        if (FD_ISSET(sockets[i]->sock, &read_fd_set))
        {
            lfrp_socket* socket_state = sockets[i];
            int result = lfrp_tunnel_recv(socket_state, tunnel_receive_stage::awaiting_auth);
            if (result <= 0)
            {
                lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
                // Close and remove the failed socket.
                close_lfrp_socket(socket_state);
                deleted_sockets.push_back(socket_state);
                removed_sockets.push_back(socket_state);
            }
            else
            {
                // A complete packet has arrived.
                if (socket_state->buffered_length >= socket_state->packet_length && socket_state->packet_length > 0 && socket_state->packet_length > 0)
                {
                    lfrp_print_info("%s Tun %s,%d: new socket recv pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                    //socket_state->Op = lfrp_op_write;
                    if (socket_state->type_code == packet_type_auth_server)
                    {
                        socket_pair_iterator iter = map_socket_pair.find(socket_state->service_number);
                        if (iter != map_socket_pair.end())
                        {  // The service number is already in use. Close the existing pair so both endpoints clean up on disconnect.
                            if (iter->second.server_side)
                            {
                                close_lfrp_socket(iter->second.server_side);
                                delete iter->second.server_side;
                            }
                            if (iter->second.visitor_side)
                            {
                                close_lfrp_socket(iter->second.visitor_side);
                                delete iter->second.visitor_side;
                            }

                            map_socket_pair.erase(iter);
                        }

                        socket_pair pair;
                        pair.server_side = socket_state;
                        pair.visitor_side = nullptr;
                        map_socket_pair.insert(std::make_pair(socket_state->service_number, pair));

                        // Consume the authentication packet.
                        char* buffer_ptr = new char[socket_state->packet_length];
                        fetch_one_packet(socket_state, buffer_ptr);
                        delete[] buffer_ptr;
                    }
                    else if (socket_state->type_code == packet_type_auth_visitor)
                    {
                        socket_pair_iterator iter = map_socket_pair.find(socket_state->service_number);
                        if (iter == map_socket_pair.end())
                        {
                            lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because no server number find\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
                            // Reject the visitor because no service is registered.
                            close_lfrp_socket(socket_state);
                            deleted_sockets.push_back(socket_state);
                        }
                        else if(iter->second.server_side)
                        {
                            if (iter->second.visitor_side)
                            { // Remove the previous visitor and notify the service.
                                lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because new Vistor connect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second.visitor_side->sock);
                                close_visitor_socket(iter->second);
                            }
                            iter->second.visitor_side = socket_state;

                            // Consume the authentication packet.
                            char* buffer_ptr = new char[socket_state->packet_length];
                            fetch_one_packet(socket_state, buffer_ptr);
                            delete[] buffer_ptr;
                        }
                    }
                    else // if (socket_state->type_code == packet_type_data)
                    {
                        lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because first pack type is not auth type\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
                        // Close a connection if its first packet fails authentication.
                        close_lfrp_socket(socket_state);
                        deleted_sockets.push_back(socket_state);
                    }

                    // Consume the complete packet.
                    removed_sockets.push_back(socket_state);
                }
            }
        }
    }

    // Remove authenticated connections from the pending list.
    for (int i = 0; i < removed_sockets.size(); i++)
    {
        if (removed_sockets[i])
        {
            for (socket_vector::iterator iter = sockets.begin(); iter != sockets.end(); iter++)
            {
                if (removed_sockets[i] == *iter)
                {
                    sockets.erase(iter);
                    break;
                }
            }
        }
    }

    // Close and remove invalid connections.
    for (int i = 0; i < deleted_sockets.size(); i++)
    {
        if (deleted_sockets[i])
        {
            delete deleted_sockets[i];
        }
    }
}

void process_read(socket_pair_map& map_socket_pair, fd_set& read_fd_set)
{
    read_active_pairs(map_socket_pair, read_fd_set);
    read_pending_connections(map_socket_pair, read_fd_set);
}

bool flush_writable_endpoint(lfrp_socket* endpoint, fd_set& write_fd_set)
{
    return !endpoint || endpoint->event_flags != lfrp_op_write
        || !FD_ISSET(endpoint->sock, &write_fd_set) || flush_select_send_queue(*endpoint);
}

void process_write(socket_pair_map& map_socket_pair, fd_set& write_fd_set)
{
    // Each direction has its own output queue. Use the write-ready set for the
    // destination, which may have become writable after the source stopped sending.
    std::vector<int> deleted_pairs;
    for (auto& entry : map_socket_pair)
    {
        socket_pair& pair = entry.second;
        if (!flush_writable_endpoint(pair.server_side, write_fd_set))
        {
            deleted_pairs.push_back(entry.first);
            close_server_socket(pair);
            continue;
        }

        if (!flush_writable_endpoint(pair.visitor_side, write_fd_set))
        {
            close_visitor_socket(pair);
        }
    }

    delete_socket_pair_from_map(deleted_pairs, map_socket_pair);
}

void check_socket_timeout(socket_pair_map& map_socket_pair)
{
    unsigned int now_seconds = get_current_seconds();
    std::vector<int> deleted_pairs;
    for (socket_pair_iterator iter = map_socket_pair.begin(); iter != map_socket_pair.end(); iter++)
    {
        socket_pair& pair = iter->second;
        if (pair.server_side && pair.server_side->sock != invalid_socket && now_seconds - pair.server_side->last_receive_seconds > 30)
        {
            lfrp_print_error("%s Tun %s,%d: Server SocketID %d disconnect because receive timeout %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.server_side->sock, now_seconds - pair.server_side->last_receive_seconds);
            // Close both sockets when the server tunnel disconnects. Both endpoints clean up on disconnect.
            deleted_pairs.push_back(iter->first);
            close_server_socket(pair);
        }
        else if (pair.visitor_side && pair.visitor_side->sock != invalid_socket && now_seconds - pair.visitor_side->last_receive_seconds > 30)
        {
            lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because receive timeout %d\n", get_current_time_string(), __FUNCTION__, __LINE__, pair.visitor_side->sock, now_seconds - pair.visitor_side->last_receive_seconds);
            // Send an end message to the server when the visitor disconnects.
            close_visitor_socket(pair);
        }
    }

    // Remove pairs with a disconnected server tunnel.
    delete_socket_pair_from_map(deleted_pairs, map_socket_pair);
}

int main_select(socket_handle& listening_socket)
{
    // Each readiness snapshot covers the listener, registered pairs, and pending
    // sockets. Keeping them in one select call lets a single thread own the routing state.
    int result = 0;
    unsigned int last_timeout_check_seconds = get_current_seconds();
    lfrp_socket listen_socket_handle;
    listen_socket_handle.sock = listening_socket;
    while (true)
    {
        // Poll for events to process.
        fd_set read_fd_set, write_fd_set;
        while (true)
        {
            const unsigned int now = get_current_seconds();
            if (now != last_timeout_check_seconds)
            {
                // Check stale pairs even during busy periods. An active service can
                // keep select from timing out while a different service is idle.
                check_socket_timeout(map_socket_pair);
                last_timeout_check_seconds = now;
            }
            FD_ZERO(&read_fd_set);
            FD_ZERO(&write_fd_set);
            FD_SET(listen_socket_handle.sock, &read_fd_set);
            socket_handle max_socket = listen_socket_handle.sock;
            for (socket_pair_iterator iter = map_socket_pair.begin(); iter != map_socket_pair.end(); iter++)
            {
                socket_pair pair = iter->second;
                // Set readiness flags for both sockets in each pair.
                if (pair.server_side && pair.server_side->sock != invalid_socket)
                {
                    lfrp_set_fds(pair.server_side, read_fd_set, write_fd_set);
                    max_socket = std::max<socket_handle>(max_socket, pair.server_side->sock);
                }
                if (pair.visitor_side && pair.visitor_side->sock != invalid_socket)
                {
                    lfrp_set_fds(pair.visitor_side, read_fd_set, write_fd_set);
                    max_socket = std::max<socket_handle>(max_socket, pair.visitor_side->sock);
                }
            }

            socket_vector deleted_sockets;
            for (int i = 0; i < sockets.size(); i++)
            {
                if (sockets[i] && sockets[i]->sock != invalid_socket)
                {
                    unsigned int timestamp = get_current_seconds();
                    if (timestamp - sockets[i]->accepted_at_seconds > 10)
                    { // Give each accepted socket ten seconds to finish registering its role.
                        deleted_sockets.push_back(sockets[i]);
                        close_lfrp_socket(sockets[i]);
                    }
                    else
                    {
                        lfrp_set_fds(sockets[i], read_fd_set, write_fd_set);
                        max_socket = std::max<socket_handle>(max_socket, sockets[i]->sock);
                    }
                }
            }

            for (int i = 0; i < deleted_sockets.size(); i++)
            {
                for (socket_vector::iterator iter = sockets.begin(); iter != sockets.end(); iter++)
                {
                    if (deleted_sockets[i] == *iter)
                    {
                        delete deleted_sockets[i];
                        sockets.erase(iter);
                        break;
                    }
                }
            }

            timeval timeval_select = { 5, 0 };
            // Wait for socket readiness. This call can block.
            result = wait_select(max_socket, &read_fd_set, &write_fd_set, NULL, &timeval_select);
            if (result <= 0)
                continue;

            if (FD_ISSET(listening_socket, &read_fd_set))
            {
                // The listener is ready. Put the accepted socket in the pending list
                // until its first complete registration supplies a service number.
                socket_handle new_client_socket = accept(listening_socket, NULL, NULL);
                if (new_client_socket != invalid_socket)
                {
                    int enable = 1;
                    if (setsockopt(new_client_socket, IPPROTO_TCP, TCP_NODELAY, (char*)&enable, sizeof(enable)) == socket_error)
                    {
                        lfrp_print_error("%s Tun %s,%d: accept socket setopt TCP_NODELAY error\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    }

                    lfrp_print_error("%s Tun %s,%d: accept new socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, new_client_socket);
                    lfrp_socket* socket_state = new lfrp_socket;
                    socket_state->sock = new_client_socket;
                    socket_state->event_flags = lfrp_op_read;
                    socket_state->accepted_at_seconds = get_current_seconds();
                    sockets.push_back(socket_state);
                }
            }
            // Check which sockets are ready for reading or writing.
            if (should_process_select_set(read_fd_set))
            {
                process_read(map_socket_pair, read_fd_set);
            }
            if (should_process_select_set(write_fd_set))
            {
                process_write(map_socket_pair, write_fd_set);
            }
        }
    }

    return result;
}
} // namespace

int run_tunnel(const tunnel_config& config)
{
    int result = 0;
    // Listen for tunnel connections.
    socket_handle listening_socket = invalid_socket;
    result = listen_socket(listening_socket, config.tunnel_bind_host.c_str(), config.port);
    if (result != 0)
    {
        return 1;
    };

    main_select(listening_socket);
    return 0;
}
