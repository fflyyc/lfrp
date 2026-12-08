#include "echo_server.h"
#include "io/epoll/epoll_loop.h"
#include "io/packet_stream.h"
#include "io/socket_connect.h"

#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <thread>

#define lfrp_ip "127.0.0.1"
constexpr int lfrp_max_send_size = 512;

namespace
{
typedef std::map<int, packet_buffers> socket_data_map;
socket_data_map* socket_data_maps = nullptr;

int echo_server_read(int index, int sock, char* buffer_ptr, int count)
{
    // The echo service queues the bytes received on this socket for its write
    // callback. The same worker processes both directions, preserving reply order.
    packet_buffer buf;
    buf.buffer_ptr = new char[count];
    memcpy(buf.buffer_ptr, buffer_ptr, count);
    buf.byte_length = count;

    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        packet_buffers& buffers = iter->second;
        buffers.push_back(buf);
        lfrp_print_info("%s %s,%d: echo_server_read socketID %d recv more than one data first size %d and cur size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, buffers[0].byte_length, count);
    }
    else
    {
        packet_buffers buffers;
        buffers.push_back(buf);
        socket_data_maps[index].insert(std::make_pair(sock, buffers));
    }
    fire_write_event(sock);

    return 0;

    int send_offset = 0;
    int result = send(sock, buffer_ptr + send_offset, count - send_offset, lfrp_send_flags);
    while ((result > 0 && result < count - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
    {
        if (result > 0 && result < count - send_offset)
        {
            send_offset += result;
        }
        else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
        { // Discard bytes already sent and wait for the next EPOLLOUT if the socket would block.
            lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, count);
            lfrp_sleep(1);
        }
        result = send(sock, buffer_ptr + send_offset, count - send_offset, lfrp_send_flags);
    }
    if (result == socket_error || result == 0)
    {
        lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
    }

    return 0;
}
int echo_server_write(int index, int sock)
{
    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        packet_buffers& buffers = iter->second;
        for (int i = 0; i < buffers.size(); i++)
        {
            packet_buffer& buf = buffers[i];
            int send_offset = 0;
            int result = send(sock, buf.buffer_ptr + send_offset, buf.byte_length - send_offset, lfrp_send_flags);
            while ((result > 0 && result < buf.byte_length - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
            {
                if (result > 0 && result < buf.byte_length - send_offset)
                {
                    send_offset += result;
                }
                else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                { // Discard bytes already sent and wait for the next EPOLLOUT if the socket would block.
                    lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length);
                    lfrp_sleep(1);
                }
                result = send(sock, buf.buffer_ptr + send_offset, buf.byte_length - send_offset, lfrp_send_flags);
            }
            if (result == socket_error || result == 0)
            {
                lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
            }
            delete[] buf.buffer_ptr;
        }
        buffers.clear();
        socket_data_maps[index].erase(iter);
    }

    return 0;
}
int echo_server_close(int index, int sock)
{
    auto& socket_data = socket_data_maps[index];
    auto pending = socket_data.find(sock);
    if (pending != socket_data.end())
    {
        for (auto& buffer : pending->second)
        {
            delete[] buffer.buffer_ptr;
        }
        socket_data.erase(pending);
    }
    close_socket_instance(index, sock);

    return 0;
}

int echo_server_timer()
{
    lfrp_print_info("%s %s,%d: echo_server_timer\n", get_current_time_string(), __FUNCTION__, __LINE__);
    common_timer();
    return 0;

}
int main_echo_epoll(int port)
{
    // Initialize the socket runtime.
    epoll_init();

    init_log("./echo_server.txt");

    // Initialize the epoll worker threads.
    set_bus_worker_callbacks(echo_server_read, echo_server_write, echo_server_close, nullptr, nullptr, echo_server_timer);
    init_worker_threads();
    socket_data_maps = new socket_data_map[thread_count];

    // Listen for echo connections.
    socket_handle listening_socket = invalid_socket;
    int result = epoll_listen_socket(epoll_fd, listening_socket, lfrp_ip, port);
    if (result != 0)
    {
        return 1;
    };

    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();

    return 0;
}
} // namespace

int run_echo_server(int port)
{
    return main_echo_epoll(port);
}
