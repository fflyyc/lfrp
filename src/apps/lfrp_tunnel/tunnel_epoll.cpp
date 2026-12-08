#include "tunnel_config.h"
#include "core/logging.h"
#include "io/packet_stream.h"
#include "tunnel_connections.h"
#include "io/epoll/epoll_loop.h"
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>


namespace
{
socket_pair_map* socket_pair_maps = nullptr;    // Each worker owns a map of service and visitor socket pairs.

using registration_clock = std::chrono::steady_clock;
constexpr auto registration_timeout = std::chrono::seconds(10);
std::mutex registration_mutex;
std::map<int, registration_clock::time_point> pending_registrations;

int tunnel_post_accept(lfrp_socket* socket_state)
{
    // The poller sets a deadline before it registers the new socket with epoll.
    // A monotonic clock keeps the deadline stable when the wall clock changes.
    std::lock_guard<std::mutex> lock(registration_mutex);
    pending_registrations.emplace(socket_state->sock, registration_clock::now() + registration_timeout);
    return 0;
}

bool remove_pending_registration(int sock)
{
    std::lock_guard<std::mutex> lock(registration_mutex);
    return pending_registrations.erase(sock) != 0;
}

// only_delete controls whether cleanup also closes the underlying sockets.
void delete_socket_pair(socket_pair_map& map_socket_pair, int service_num, bool only_delete)
{
    socket_pair pair;
    pair.server_side = pair.visitor_side = nullptr;
    socket_pair_iterator iter = map_socket_pair.find(service_num);
    if (iter != map_socket_pair.end())
    {  // The service number is already in use. Close the existing pair so both endpoints clean up on disconnect.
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
    // Registration changes the worker's routing table. The server creates a pair
    // for the service number, and a visitor can join once that server is present.
    if (socket_state->type_code == packet_type_auth_server)
    {
        lfrp_print_info("%s Tun %s,%d: process_first_read_packet SocketID %d ServiceNumber %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, socket_state->service_number);
        delete_socket_pair(socket_pair_maps[index], socket_state->service_number, false);

        socket_pair pair;
        pair.server_side = socket_state;
        pair.visitor_side = nullptr;
        socket_pair_maps[index].insert(std::make_pair(socket_state->service_number, pair));

        // Consume the authentication packet.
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
            // Reject the visitor because no service is registered.
            close_lfrp_socket(socket_state);
            delete socket_state;
            return -1;
        }
        else if (iter->second.server_side)
        {
            if (iter->second.visitor_side)
            { // Remove the previous visitor and notify the service.
                lfrp_print_error("%s Tun %s,%d: Vistor SocketID %d disconnect because new Vistor connect\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->second.visitor_side->sock);
                close_visitor_socket(iter->second);
                fire_write_event(iter->second.server_side->sock);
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
        delete socket_state;
        return -1;
    }
    return 0;
}

// The initial read may contain registration and data together. Process those
// buffered bytes on the service worker before reading any new bytes from TCP.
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

    // Handle the first authentication packet.
    if (process_first_read_packet(index, sock, socket_state) < 0)
    { // Stop forwarding if parsing the first packet fails.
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
        if (pair.visitor_side && move_send_wire_packets(pair.server_side, pair.visitor_side))
        {
            lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
            //pair.visitor_side->Op = lfrp_op_write;
            fire_write_event(pair.visitor_side->sock);
        }
    }
    else if (pair.visitor_side && pair.visitor_side->sock == sock)
    {
        if (pair.server_side && move_send_wire_packets(pair.visitor_side, pair.server_side))
        {
            lfrp_print_info("%s Svr %s,%d: Vistor send pack to Server\n", get_current_time_string(), __FUNCTION__, __LINE__);
            //pair.server_side->Op = lfrp_op_write;
            fire_write_event(pair.server_side->sock);
        }
    }
    return 0;
}

int tunnel_read(int index, int sock, char* buffer_ptr, int count)
{
    // Before registration the descriptor chooses a worker. After registration
    // the service number routes both halves of a pair to the same worker.
    int service_num = get_service_number(sock);
    int thread_index = service_num == -1 ? get_thread_index_by_num(sock) : get_thread_index_by_num(service_num);
    std::vector<int> deleted_pairs;
    if (service_num != -1)
    {
        socket_pair_map::iterator iter = socket_pair_maps[index].find(service_num);
        socket_pair& pair = iter->second;
        if (pair.server_side && pair.server_side->sock == sock)
        {
            int result = add_tunnel_recv_data(pair.server_side, buffer_ptr, count, tunnel_receive_stage::forwarding);
            if (result <= 0)
            {
                // Close both sockets when the server tunnel disconnects. Both endpoints clean up on disconnect.
                close_server_socket(pair);
                delete_socket_pair(socket_pair_maps[index], service_num,true);
            }
            else
            {
                if (pair.visitor_side && move_send_wire_packets(pair.server_side, pair.visitor_side))
                {
                    lfrp_print_info("%s Tun %s,%d: Server send pack to Vistor\n", get_current_time_string(), __FUNCTION__, __LINE__);
                    //pair.visitor_side->Op = lfrp_op_write;
                    fire_write_event(pair.visitor_side->sock);
                }
            }
        }
        else if (pair.visitor_side && pair.visitor_side->sock == sock)
        {
            int result = add_tunnel_recv_data(pair.visitor_side, buffer_ptr, count, tunnel_receive_stage::forwarding);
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
                    //pair.server_side->Op = lfrp_op_write;
                    fire_write_event(pair.server_side->sock);
                }
            }
        }
    }
    else
    { // Treat an unpaired socket as a new connection. A late read on a removed visitor may fail first-packet validation.
        lfrp_socket* socket_state = get_sock_from_instance_map(sock); // TODO: Allocate socket state on the worker to reduce main-thread stalls. Idle new connections still need a timeout.
        if (socket_state == nullptr)
        {
            lfrp_print_error("%s Tun %s,%d: new SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
            return 0;
        }

        int result = add_tunnel_recv_data(socket_state, buffer_ptr, count, tunnel_receive_stage::awaiting_auth);
        if (result <= 0)
        {
            lfrp_print_error("%s Tun %s,%d: new SocketID %d disconnect because read from Server err %d wsaerr %x\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, result, get_last_socket_error());
            // Close and remove the failed socket.
            remove_pending_registration(sock);
            close_lfrp_socket(socket_state);
            delete socket_state;
        }
        else
        {
            // A complete packet has arrived.
            if (socket_state->buffered_length >= socket_state->packet_length && socket_state->packet_length > 0)
            {
                // Registration and timeout compete to remove the same pending entry.
                // If the timer won, the original worker already has a close queued.
                if (!remove_pending_registration(sock))
                    return 0;

                lfrp_print_info("%s Tun %s,%d: new socket recv pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                // Assign the new connection to the worker for its service number.
                int thread_index = get_thread_index_by_num(socket_state->service_number);
                set_service_number(sock, socket_state->service_number);

                // Hand off the connection if it belongs to a different worker.
                if (thread_index != index)
                { // Keep the packet buffered until the service-number worker can process it.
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
    int service_num = get_service_number(sock);
    if (service_num == -1 || get_thread_index_by_num(service_num) != index)
    {
        return 0;
    }

    socket_pair_map& pairs = socket_pair_maps[index];
    auto iter = pairs.find(service_num);
    if (iter == pairs.end())
    {
        return 0;
    }

    socket_pair& pair = iter->second;
    if (pair.server_side && pair.server_side->sock == sock)
    {
        if (!flush_epoll_send_queue(*pair.server_side))
        {
            close_server_socket(pair);
            delete_socket_pair(pairs, service_num, true);
        }
    }
    else if (pair.visitor_side && pair.visitor_side->sock == sock
        && !flush_epoll_send_queue(*pair.visitor_side, 0, record_type_ctun_send))
    {
        close_visitor_socket(pair);
    }
    return 0;
}

int tunnel_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state == nullptr)
    {
        lfrp_print_info("%s Tun %s,%d: SocketID %d cant find instance\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        return 0;
    }

    // Dispatch by endpoint role as in the read path.
    int result = 0;
    int service_num = get_service_number(sock);
    int thread_index = service_num == -1 ? get_thread_index_by_num(sock) : get_thread_index_by_num(service_num);
    if (thread_index != index)
    { // A new socket can be readable and writable at once. The first write event can arrive before the read path finishes the handoff.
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
                // Close both sockets when the server tunnel disconnects. Both endpoints clean up on disconnect.
                close_server_socket(pair);
                delete_socket_pair(socket_pair_maps[index], service_num, true);
                return 0;
            }
            else if (pair.visitor_side && pair.visitor_side->sock == sock)
            {
                lfrp_print_error("%s Tun %s,%d: cli socketID %d close\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
                // Send an end message to the server when the visitor disconnects.
                close_visitor_socket(pair);
                return 0;
            }
        }
    }

    lfrp_print_error("%s Tun %s,%d: can't find socketID %d", get_current_time_string(), __FUNCTION__, __LINE__, sock);
    remove_pending_registration(sock);
    close_socket_instance(index, sock);

    return -1;
}

int tunnel_timer()
{
    common_timer();

    const auto now = registration_clock::now();
    std::lock_guard<std::mutex> lock(registration_mutex);
    for (auto iter = pending_registrations.begin(); iter != pending_registrations.end();)
    {
        if (iter->second > now)
        {
            ++iter;
            continue;
        }
        const int sock = iter->first;
        iter = pending_registrations.erase(iter);
        // Queue the close while registration is still excluded. The poller never
        // touches the receive state or deletes a socket still in use by a worker.
        fire_close_event(sock);
    }
    return 0;
}
} // namespace

int run_tunnel(const tunnel_config& config)
{
    int result = 0;
    epoll_init();
    init_log("./lfrp_tunnel.txt");
    // Initialize the epoll worker threads.
    set_bus_worker_callbacks(tunnel_read, tunnel_write, tunnel_close, tunnel_process_first_read, tunnel_post_accept, tunnel_timer);
    init_worker_threads();
    socket_pair_maps = new socket_pair_map[thread_count];

    // Listen for tunnel connections.
    socket_handle listening_socket = invalid_socket;
    result = epoll_listen_socket(epoll_fd, listening_socket, config.tunnel_bind_host.c_str(), config.port);
    if (result != 0)
    {
        return 1;
    };

    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();
    return 0;
}
