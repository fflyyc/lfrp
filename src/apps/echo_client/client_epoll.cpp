#include "echo_client.h"
#include "io/epoll/epoll_loop.h"
#include "io/packet_stream.h"
#include "io/socket_connect.h"

#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <thread>

#include<sys/time.h>
#include <atomic>
#include <unistd.h>


constexpr int lfrp_max_send_size = 512;

namespace
{
#define lfrp_test_loop_count  500
typedef std::map<int, std::string> socket_data_map;
socket_data_map* socket_data_maps = nullptr;
std::atomic<int> correct_count(0);
std::atomic<int> connect_count(0);
std::atomic<int> close_count(0);
struct timeval start_time_value;

// Global map from socket descriptors to socket state.
std::shared_mutex mtx_echo_sock_to_instance;
std::map<int, lfrp_socket*> map_echo_sock_to_class;
void echo_add_sock_to_instance_map(int sock, lfrp_socket* socket_state)
{
    write_lock lock(mtx_echo_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.find(sock);
    if (iter != map_echo_sock_to_class.end())
    {
        map_echo_sock_to_class.erase(iter);;
    }
    map_echo_sock_to_class.insert(std::make_pair(sock, socket_state));
}

void echo_remove_sock_from_instance_map(int sock)
{
    write_lock lock(mtx_echo_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.find(sock);
    if (iter != map_echo_sock_to_class.end())
    {
        map_echo_sock_to_class.erase(iter);;
    }
}

void report_echo_test()
{
    struct timeval end_time_value;
    gettimeofday(&end_time_value, NULL);
    int elapsed_ms = 1000* (end_time_value.tv_sec - start_time_value.tv_sec) + (end_time_value.tv_usec - start_time_value.tv_usec) / 1000;

    int successful_count = correct_count;
    int closed_count = close_count;
    double count_per_second = thread_count * lfrp_test_loop_count / ((double)elapsed_ms / 1000);
    lfrp_print_error("%s %s,%d: test finish take %dms with %d correct in %d test count, TPC %f\n", get_current_time_string(), __FUNCTION__, __LINE__, elapsed_ms, successful_count, closed_count, count_per_second);
#ifdef lfrp_log_to_file
    printf("%s %s,%d: test finish take %dms with %d correct in %d test count, TPC %f\n", get_current_time_string(), __FUNCTION__, __LINE__, elapsed_ms, successful_count, closed_count, count_per_second);
#endif

    // Report failures. For example, a busy echo_server may fall behind on accept during a single-machine test.
    for (size_t i = 0; i < thread_count; i++)
    {
        for (socket_data_map::iterator iter = socket_data_maps[i].begin(); iter != socket_data_maps[i].end(); iter++)
        {
            //if (iter->second.length() == 0)
            {
                lfrp_print_error("%s %s,%d: SocketID %d with data size %d didn't recv data\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->first, iter->second.length());
            }
        }
    }

    for (std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.begin(); iter != map_echo_sock_to_class.end(); iter++)
    {
        lfrp_print_error("%s %s,%d: SocketID %d didn't close\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->first);
    }

}

int echo_client_trans(int index, int sock, lfrp_socket* socket_state)
{
    return 0;
}

int echo_client_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (!socket_state)
    { // The socket is closed. Skip sending.
        return 0;
    }

    lfrp_print_info("%s %s,%d: thread %d SocketID %d close\n", get_current_time_string(), __FUNCTION__, __LINE__, index, sock);
    //close(sock);
    //add_delay_close(sock);
    close_socket_instance(index, sock);
    echo_remove_sock_from_instance_map(sock);

    close_count++;

    if (close_count == lfrp_test_loop_count * thread_count)
    {
        request_epoll_stop();
    }

    return 0;
}

int echo_client_read(int index, int sock, char* buffer_ptr, int count)
{
    // Compare the returned bytes with the payload saved for this socket. This
    // smoke test counts a partial read as a failure; loopback.py tests stream assembly.
    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        std::string& str = iter->second;
        std::string received_text(buffer_ptr, count);
        if (str.length() > count)
        {
            lfrp_print_error("%s %s,%d: SocketID %d recv part pack\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        }
        else if (str.compare(received_text) != 0)
        {
            lfrp_print_error("%s %s,%d: SocketID %d with %d:%s recv error data %d:%s\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str(), received_text.length(), received_text.c_str());
        }
        else
        {
            correct_count++;
            lfrp_print_info("%s %s,%d: OK: SocketID %d recv: %d:%s\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str());
            //str.clear();
        }
        socket_data_maps[index].erase(iter);
    }
    else
    {
        lfrp_print_error("%s %s,%d: cant find SocketID %d \n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
    }

    // Close the socket after comparing the response.
    //fire_close_event(sock);
    echo_client_close(index, sock);     // Close directly to prevent another write from running before a queued close event.

    return 0;
}

int echo_client_write(int index, int sock)
{
    if (socket_data_maps[index].find(sock) != socket_data_maps[index].end())
    { // The payload has already been sent.
        return 0;
    }

    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (!socket_state)
    { // The socket is closed. Skip sending.
        return 0;
    }

    char test_buffer[100] = { '0' };
    sprintf(test_buffer, "%d,%d:", index, sock);
    std::string str = test_buffer; // "test";
    int message_size = rand() % lfrp_max_send_size;
    for (size_t i = 0; i < message_size; i++)
    {
        //char c = (rand() % 26) + 'a';
        char c = (i % 26) + 'a';
        str += c;
    }
    socket_data_maps[index].insert(std::make_pair(sock, str));
    int send_offset = 0;
    int result = send(sock, str.c_str() + send_offset, str.length() - send_offset, lfrp_send_flags);
    while ((result > 0 && result < str.length() - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
    {
        if (result > 0 && result < str.length() - send_offset)
        {
            send_offset += result;
        }
        else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
        { // Discard bytes already sent and wait for the next EPOLLOUT if the socket would block.
            lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr %d\n", get_current_time_string(), __FUNCTION__, __LINE__, str.length(), get_last_socket_error());
            lfrp_sleep(1);
            //fire_write_event(sock);
        }
        result = send(sock, str.c_str() + send_offset, str.length() - send_offset, lfrp_send_flags);
    }
    if (result == socket_error || result == 0)
    {
        lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
    }
    else
    {
        lfrp_print_info("%s %s,%d: SocketID %d send data size %d:%s err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str(), result);
    }
    return 0;
}

void echo_connect_worker(int index, const char* ip_addr, int port)
{
    // Generate test connections separately from the readiness loop so connect
    // setup can overlap with reads and writes for connections already in flight.
    for (size_t i = 0; i < lfrp_test_loop_count; i++)
    {
        if (epoll_stop_requested())
        {
            return;
        }

        // Wait when too many connections are pending.
        if (connect_count - close_count > 100)
        {
            usleep(1 * 1000);
        }

        int sock = invalid_socket;
        //epoll_connect_socket(epoll_fd, sock, ip_addr, port);
        //fire_trans_event(sock);
        connect_count++;
        lfrp_socket* socket_state = new lfrp_socket;
        if (socket_state)
        {
            if (pre_connect_socket(socket_state->sock, ip_addr, port) != 0)
            {
                lfrp_print_error("%s connect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
                delete socket_state;
                ++close_count;
            }
            else
            {
                lfrp_print_info("%s %s,%d: echo_connect_worker connect SocketID %d \n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
                // Publish the socket in the global state first.
                sock = socket_state->sock;
                add_sock_to_instance_map(sock, socket_state);    // Register the socket state so readiness handlers can find it.
                echo_add_sock_to_instance_map(sock, socket_state);

                // Start the connection.
                int result = process_connect_socket(socket_state->sock, ip_addr, port);
                result = epoll_post_connect_socket(epoll_fd, socket_state->sock, ip_addr, port, result);
                if (result < 0)
                {
                    lfrp_print_error("%s %s,%d: epoll_post_connect_socket error: %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                    echo_remove_sock_from_instance_map(sock);
                    close_lfrp_socket(socket_state);
                    delete socket_state;
                    ++close_count;
                }
                else
                {
                    //fire_trans_event(sock);                   // Queue the handoff even if a write-ready notification arrives first.
                }
            }
        }
        else
        {
            lfrp_print_error("%s %s,%d: thread %d index %d new CLfrpSocket error\n", get_current_time_string(), __FUNCTION__, __LINE__, index, i);
        }
    }
}

int echo_client_timer()
{
    common_timer();

    if (!epoll_stop_requested())
    {
        struct timeval end_time_value;
        gettimeofday(&end_time_value, NULL);
        int elapsed_ms = 1000 * (end_time_value.tv_sec - start_time_value.tv_sec) + (end_time_value.tv_usec - start_time_value.tv_usec) / 1000;
        int end_time = thread_count * lfrp_test_loop_count * 1000 / 2 / 4;
        end_time = end_time > 5 ? end_time / 2 : end_time;
        if (elapsed_ms > 30 * 1000/*end_time*/)  // TODO: Tune the timeout for the machine running the test.
        {
            request_epoll_stop();
        }
    }
    return 0;
}

int main_echo_epoll(const std::string& ip, int port)
{
    // Initialize the socket runtime.
    epoll_init();

    init_log("./echo_client.txt");

    // Initialize the epoll worker threads.
    set_bus_worker_callbacks(echo_client_read, echo_client_write, echo_client_close, echo_client_trans, nullptr, echo_client_timer);
    init_worker_threads();
    socket_data_maps = new socket_data_map[thread_count];
    gettimeofday(&start_time_value, NULL);

    std::vector<std::thread> echo_client_threads;
    echo_client_threads.reserve(thread_count);
    for (int i = 0; i < thread_count; i++)
    {
        echo_client_threads.emplace_back(echo_connect_worker, i, ip.c_str(), port);
    }

    socket_handle listening_socket = invalid_socket;
    main_epoll(epoll_fd, listening_socket);
    request_epoll_stop();
    for (auto& thread : echo_client_threads)
        thread.join();
    exit_worker_threads();
    report_echo_test();

    return 0;
}
} // namespace

int run_echo_client(const std::string& ip, int port)
{
    return main_echo_epoll(ip, port);
}
