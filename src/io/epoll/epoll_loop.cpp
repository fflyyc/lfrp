#include "io/epoll/epoll_loop.h"
#include "io/packet_stream.h"
#include "io/socket_connect.h"

#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <thread>

#include <sys/resource.h>
#include <sys/timerfd.h>
#include <fcntl.h>
#include <unistd.h>

int epoll_fd = 0;
int thread_count = 1;

// The pipe sends epoll add and delete requests to the main thread.
static int pipe_fds[2] = {-1};

// Timer file descriptor.
static int timer_fd = -1;

// Global map from socket descriptors to socket state.
static std::shared_mutex mtx_sock_to_instance;
static std::map<int, lfrp_socket*> map_sock_to_class;

// Worker thread event synchronization.
static std::atomic<bool> exit_requested{false};

bool epoll_stop_requested()
{
    return exit_requested;
}

void request_epoll_stop()
{
    exit_requested = true;
}

static std::condition_variable* worker_conditions = nullptr;
static std::mutex* worker_mutexes = nullptr;
static std::thread** worker_threads = nullptr;
static int* worker_flag_array = nullptr;
static std::vector<int>* receive_socket_queues = nullptr;
static std::vector<int>* send_socket_queues = nullptr;
static std::vector<int>* close_socket_queues = nullptr;
static std::vector<int>* transfer_socket_queues = nullptr;
static std::vector<int>* heartbeat_socket_queues = nullptr;
static sequence_map* sequence_maps = nullptr;

// Application callbacks.
static fn_bus_read fn_bus_read_callback = nullptr;
static fn_bus_write fn_bus_write_callback = nullptr;
static fn_bus_close fn_bus_close_callback = nullptr;
static fn_bus_trans fn_bus_trans_callback = nullptr;
static fn_bus_post_accept fn_bus_post_accept_callback = nullptr;
static fn_bus_timer fn_bus_timer_callback = nullptr;

// Maps socket descriptors to service numbers.
static std::shared_mutex mtx_sock_to_svr_num;
static std::map<int, int> map_sock_to_service_num;

// Reconnect state.
static std::mutex mtx_re_connect;
static std::map<int, unsigned int>  map_service_num_to_time;        // Scheduled reconnect times. A new request refreshes the timestamp.
// Delayed close state.
static std::mutex mtx_delay_close;
static std::map<int, unsigned int>  map_close_sock_to_time;        // Scheduled socket close times. A new request refreshes the timestamp.

void add_sock_to_instance_map(int sock, lfrp_socket* socket_state)
{
    write_lock lock(mtx_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_sock_to_class.find(sock);
    if (iter != map_sock_to_class.end())
    {
        map_sock_to_class.erase(iter);;
    }
    map_sock_to_class.insert(std::make_pair(sock, socket_state));
}

void remove_sock_from_instance_map(int sock)
{
    write_lock lock(mtx_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_sock_to_class.find(sock);
    if (iter != map_sock_to_class.end())
    {
        map_sock_to_class.erase(iter);;
    }
}

lfrp_socket* get_sock_from_instance_map(int sock)
{
    read_lock lock(mtx_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_sock_to_class.find(sock);
    if (iter != map_sock_to_class.end())
    {
        return iter->second;
    }
    return nullptr;
}

void worker_wait(std::condition_variable& cv_wait, std::mutex& mtx_wait, int& worker_flag)
{
    std::unique_lock<std::mutex> lock(mtx_wait);
    if (worker_flag)
    {
        return;
    }
    cv_wait.wait(lock, [&worker_flag]
        {
            return worker_flag != 0;
        });
}

void worker_notify(std::condition_variable& cv_wait, std::mutex& mtx_wait, int& worker_flags, int added_flag)
{
    std::unique_lock<std::mutex> lock(mtx_wait);
    worker_flags |= added_flag;
    lock.unlock();
    cv_wait.notify_one();
}

void epoll_add_event(int epoll_fd, int fd, int state)
{
    struct epoll_event ev;
    ev.events = state;
    ev.data.fd = fd;
    int result = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    if (result != 0)
    {
        lfrp_print_error("%s %s,%d: epoll_add_event socketID %d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, fd, result);
    }
}

void epoll_delete_event(int epoll_fd, int fd, int state)
{
    struct epoll_event ev;
    ev.events = state;
    ev.data.fd = fd;
    int result = epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, &ev);
    if (result != 0)
    {
        lfrp_print_error("%s %s,%d: epoll_delete_event socketID %d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, fd, result);
    }
}

void epoll_init()
{
    /* Set the maximum number of open files allowed per process. */
    struct rlimit rt;
    rt.rlim_max = rt.rlim_cur = lfrp_max_file_number;
    if (setrlimit(RLIMIT_NOFILE, &rt) == -1) {
        lfrp_print_error("setrlimit error");
        exit(1);
    }
}

// Connecting before registering with epoll may miss a fast completion. Use pre_connect_socket, process_connect_socket, and epoll_post_connect_socket together.
int epoll_connect_socket(socket_handle epoll_fd, socket_handle& connecting_socket, const char* ip_address, int port)
{
    const int setup = pre_connect_socket(connecting_socket, ip_address, port);
    const int result = setup < 0 ? 0 : process_connect_socket(connecting_socket, ip_address, port);
    if (result < 0 && errno != EINPROGRESS)
    {
        close(connecting_socket);
        lfrp_print_error("%s %s,%d: connect socket %s:%d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, errno);
        return -1;
    }

    epoll_add_event(epoll_fd, connecting_socket, lfrp_default_epoll_stat);
    return 0;
}

int epoll_post_connect_socket(socket_handle epoll_fd, socket_handle& connecting_socket, const char* ip_address, int port, int result)
{
    if (result < 0 && errno != EINPROGRESS)
    {
        // The caller removes the registered instance and closes its socket.
        lfrp_print_error("%s %s,%d: connect socket %s:%d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, errno);
        return -1;
    }

    epoll_add_event(epoll_fd, connecting_socket, lfrp_default_epoll_stat);
    return 0;
}

int epoll_listen_socket(socket_handle epoll_fd, socket_handle& listening_socket, const char* ip_address, int port)
{
    int result = listen_socket(listening_socket, ip_address, port);
    if (result != 0)
    {
        return 1;
    };
    epoll_add_event(epoll_fd, listening_socket, lfrp_listen_epoll_stat);
    return 0;
}

int pipe_read(int index, int sock, char* buffer_ptr, int count)
{
    //lfrp_print_info("%s %s,%d: pipe_read fd %d size %d \n", get_current_time_string(), __FUNCTION__, __LINE__, sock, count);
    char* data_ptr = buffer_ptr;
    while (count >= sizeof(epoll_pipe_data))
    {
        epoll_pipe_data* pipe_data = (epoll_pipe_data*)data_ptr;
        int fd = pipe_data->fd;
        if (pipe_data->op == lfrp_pipe_op_add_epoll)
        {
            struct epoll_event ev;
            ev.events = lfrp_default_epoll_stat;
            ev.data.fd = fd;
            int result = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
            if (result != 0)
            {
                lfrp_print_error("%s %s,%d: pipe_read addEpoll socketID %d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, fd, result);
            }
        }
        else if (pipe_data->op == lfrp_pipe_op_del_epoll)
        {
            struct epoll_event ev;
            ev.events = lfrp_default_epoll_stat;
            ev.data.fd = fd;
            int result = epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, NULL/*&ev*/);
            if (result != 0)
            {
                lfrp_print_error("%s %s,%d: pipe_read delEpoll socketID %d error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, fd, result);
            }
        }
        data_ptr += sizeof(epoll_pipe_data);
        count -= sizeof(epoll_pipe_data);
    }
    return 0;
}

int pipe_close(int index, int sock)
{
    lfrp_print_error("%s %s,%d: pipe_close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
    return 0;
}

void epoll_read_et_pipe(int index, int socket_fd, fn_read cb_read, fn_close cb_close)
{
    lfrp_print_info("%s %s,%d: epoll_read_et_pipe thread %d begin\n", get_current_time_string(), __FUNCTION__, __LINE__, index);
    char buf[lfrp_recv_buffer_size];
    while (1)
    { // Drain edge-triggered reads until EAGAIN.
        memset(buf, '\0', lfrp_recv_buffer_size);
        int ret = read(socket_fd, buf, lfrp_recv_buffer_size);
        lfrp_print_info("%s %s,%d: epoll_read_et_pipe thread %d recv ret %d\n", get_current_time_string(), __FUNCTION__, __LINE__, index, ret);
        if (ret < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                break;
            }
            if (cb_close)
            {
                cb_close(index, socket_fd);
            }
            break;
        }
        else if (ret == 0)
        {
            if (cb_close)
            {
                cb_close(index, socket_fd);
            }
        }
        else
        {
            if (cb_read)
            {
                cb_read(index, socket_fd, buf, ret);
            }
        }
    }
    lfrp_print_info("%s %s,%d: epoll_read_et_pipe thread %d end\n", get_current_time_string(), __FUNCTION__, __LINE__, index);
}

void epoll_read_et(int index, int socket_fd, fn_read cb_read, fn_close cb_close)
{
    // Edge-triggered readiness can cover many reads. Drain the socket until the
    // kernel reports that it would block or the connection closes.
    lfrp_print_info("%s %s,%d: epoll_read_et thread %d begin\n", get_current_time_string(), __FUNCTION__, __LINE__, index);
    char buf[lfrp_recv_buffer_size];
    while (1)
    { // Drain edge-triggered reads until EAGAIN.
        memset(buf, '\0', lfrp_recv_buffer_size);
        int ret = recv(socket_fd, buf, lfrp_recv_buffer_size, 0);
        lfrp_print_info("%s %s,%d: epoll_read_et thread %d recv ret %d\n", get_current_time_string(), __FUNCTION__, __LINE__, index, ret);
        if (ret < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                break;
            }
            if (cb_close)
            {
                cb_close(index, socket_fd);
            }
            break;
        }
        else if (ret == 0)
        {
            if (cb_close)
            {
                cb_close(index, socket_fd);
            }
            break;
        }
        else
        {
            if (cb_read)
            {
                cb_read(index, socket_fd, buf, ret);
            }
        }
    }
    lfrp_print_info("%s %s,%d: epoll_read_et thread %d end\n", get_current_time_string(), __FUNCTION__, __LINE__, index);
}

// Edge-triggered event loop.
void epoll_run_et(int epoll_fd, epoll_event* events, int event_count, socket_handle& listen_fd, fn_epoll_read cb_read, fn_epoll_write cb_write, fn_epoll_close cb_close)
{
    // The polling thread accepts connections and turns readiness into notifications.
    // The worker selected for each socket reads and updates its protocol state.
    lfrp_print_info("%s %s,%d: epoll_run_et has trigger %d events\n", get_current_time_string(), __FUNCTION__, __LINE__, event_count);
    for (int i = 0; i < event_count; i++)
    {
        int socket_fd = events[i].data.fd;
        lfrp_print_info("%s %s,%d: epoll_run_et the %d event is socket %d with event 0x%x\n", get_current_time_string(), __FUNCTION__, __LINE__, i, socket_fd, events[i].events);
        if (socket_fd == listen_fd)
        {
            //struct sockaddr_in client_address;
            //socklen_t client_addrlength = sizeof(client_address);
            //int connection_fd = accept(listen_fd, (struct sockaddr*)&client_address, &client_addrlength);
            int connection_fd = accept(listen_fd, NULL, NULL);
            if (connection_fd != invalid_socket)
            {
                int enable = 1;
                if (setsockopt(connection_fd, IPPROTO_TCP, TCP_NODELAY, (char*)&enable, sizeof(enable)) == socket_error)
                {
                    lfrp_print_error("%s Tun %s,%d: accept socket setopt TCP_NODELAY error\n", get_current_time_string(), __FUNCTION__, __LINE__);
                }

                /* Nonblocking connection. */
                int flags;
                flags = fcntl(connection_fd, F_GETFL, NULL);
                int operation_result = fcntl(connection_fd, F_SETFL, flags | O_NONBLOCK);

                lfrp_print_info("%s Tun %s,%d: accept new socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, connection_fd);
                // TODO: Allocating socket state on the main thread slows acceptance. For the tunnel, consider deferring allocation to the read path and still time out idle connections. Keep the client accept path in mind as well.
                lfrp_socket* socket_state = new lfrp_socket;
                socket_state->sock = connection_fd;
                add_sock_to_instance_map(connection_fd, socket_state);
                if (fn_bus_post_accept_callback)
                {
                    fn_bus_post_accept_callback(socket_state);
                }
                epoll_add_event(epoll_fd, connection_fd, lfrp_default_epoll_stat);
            }
            else
            {
                lfrp_print_error("%s Tun %s,%d: accept error socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, connection_fd);
            }
        }
        else if (socket_fd == pipe_fds[0])
        { // The notification pipe is readable.
            if (events[i].events & EPOLLIN)
            {
                epoll_read_et_pipe(0, socket_fd, pipe_read, pipe_close);
            }
        }
        else if (socket_fd == timer_fd)
        {
            // The one-second timer fired.
            if (fn_bus_timer_callback)
            {
                fn_bus_timer_callback();
            }
        }
        else
        {
            if (events[i].events & EPOLLIN)
            {
                if (cb_read(socket_fd) < 0)
                    cb_close(socket_fd);
            }
            /*else */if (events[i].events & EPOLLOUT)
            {
                if (cb_write(socket_fd) < 0)
                    cb_close(socket_fd);
            }
            //else // Treat EPOLLRDHUP and EPOLLERR as close events.
            if ((events[i].events & EPOLLRDHUP) || (events[i].events & EPOLLERR))
            { // TODO: Consider all close flags when releasing the socket.
                cb_close(socket_fd);
            }
        }
    }
}

int get_first_socket(std::vector<int>& socket_queue, std::mutex& mtx)
{
    int sock = invalid_socket;
    std::unique_lock<std::mutex> lock(mtx);
    if (socket_queue.size() > 0)
    {
        sock = socket_queue[0];
        socket_queue.erase(socket_queue.begin());
    }
    lock.unlock();
    return sock;
}

void move_socket_vec(std::vector<int>& destination_sockets, std::vector<int>& source_sockets, std::mutex& mtx)
{
    std::unique_lock<std::mutex> lock(mtx);
    destination_sockets.insert(destination_sockets.end(), source_sockets.begin(), source_sockets.end());
    source_sockets.clear();
    lock.unlock();
}

int get_thread_index_by_num(int number)
{
    if (number < 0)
    {
        number = -number;
    }
    return number % thread_count;
}

int get_thread_index(int sock)
{
    int thread_index = get_thread_index_by_num(sock); // Assign new connections to workers by taking the socket descriptor modulo the worker count.
    read_lock lock_sock(mtx_sock_to_svr_num);
    std::map<int, int>::iterator iter = map_sock_to_service_num.find(sock);
    if (iter != map_sock_to_service_num.end())
    {
        thread_index = get_thread_index_by_num(iter->second); // Route paired sockets to the same worker by service number so pair operations need no lock.
    }
    lock_sock.unlock();
    return thread_index;
}

int get_service_number(int sock)
{
    int service_num = -1;
    read_lock lock_sock(mtx_sock_to_svr_num);
    std::map<int, int>::iterator iter = map_sock_to_service_num.find(sock);
    if (iter != map_sock_to_service_num.end())
    {
        service_num = iter->second; // Route paired sockets to the same worker by service number so pair operations need no lock.
    }
    lock_sock.unlock();
    return service_num;
}

void set_service_number(int sock, int service_num)
{
    write_lock lock_sock(mtx_sock_to_svr_num);
    if (service_num == -1)
    {
        std::map<int, int>::iterator iter = map_sock_to_service_num.find(sock);
        if (iter != map_sock_to_service_num.end())
        {
            map_sock_to_service_num.erase(iter);
        }
        return;
    }
    std::map<int, int>::iterator iter = map_sock_to_service_num.find(sock);
    if (iter != map_sock_to_service_num.end())
    {
        iter->second = service_num;
    }
    else
    {
        map_sock_to_service_num.insert(std::make_pair(sock, service_num));
    }
}

// Maps socket descriptors to service numbers.
static std::shared_mutex mtx_svr_num_to_sock;
static std::map<int, int> map_svr_num_to_sock;
int get_socket_by_service_number(int service_num)
{
    int sock = -1;
    read_lock lock_sock(mtx_svr_num_to_sock);
    std::map<int, int>::iterator iter = map_svr_num_to_sock.find(service_num);
    if (iter != map_svr_num_to_sock.end())
    {
        sock = iter->second; // Route paired sockets to the same worker by service number so pair operations need no lock.
    }
    lock_sock.unlock();
    return sock;
}
void set_socket_by_service_number(int service_num, int sock)
{
    write_lock lock_sock(mtx_svr_num_to_sock);
    if (sock == invalid_socket)
    {
        std::map<int, int>::iterator iter = map_svr_num_to_sock.find(service_num);
        if (iter != map_svr_num_to_sock.end())
        {
            map_svr_num_to_sock.erase(iter);
        }
        return;
    }

    std::map<int, int>::iterator iter = map_svr_num_to_sock.find(service_num);
    if (iter != map_svr_num_to_sock.end())
    {
        iter->second = sock;
    }
    else
    {
        map_svr_num_to_sock.insert(std::make_pair(service_num, sock));
    }
}
std::vector<int> get_active_service_sockets()
{
    std::vector<int> socket_queue;
    int sock = -1;
    read_lock lock_sock(mtx_svr_num_to_sock);
    for (std::map<int, int>::iterator iter = map_svr_num_to_sock.begin(); iter != map_svr_num_to_sock.end(); iter++)
    {
        if (iter->second != invalid_socket)
        {
            socket_queue.push_back(iter->second);
        }
    }
    lock_sock.unlock();
    return socket_queue;
}

// The main thread assigns the socket to its worker.
int fire_read_event(int sock)
{
    int thread_index = get_thread_index(sock);
    lfrp_print_info("%s Tun %s,%d: fire_read_event socketID %d ThreadID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, thread_index);
    std::unique_lock<std::mutex> lock(worker_mutexes[thread_index]);
    receive_socket_queues[thread_index].push_back(sock);
    lock.unlock();
    worker_notify(worker_conditions[thread_index], worker_mutexes[thread_index], worker_flag_array[thread_index], EPOLLIN);
    return 0;
}

// On the main thread, this is a level-triggered readiness notification. On a worker, it means data is ready to send.
int fire_write_event(int sock)
{
    int thread_index = get_thread_index(sock);
    lfrp_print_info("%s Tun %s,%d: fire_write_event socketID %d ThreadID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, thread_index);
    std::unique_lock<std::mutex> lock(worker_mutexes[thread_index]);
    send_socket_queues[thread_index].push_back(sock);
    lock.unlock();
    worker_notify(worker_conditions[thread_index], worker_mutexes[thread_index], worker_flag_array[thread_index], EPOLLOUT);
    return 0;
}

int fire_close_event(int sock)
{
    int thread_index = get_thread_index(sock);
    lfrp_print_info("%s Tun %s,%d: fire_close_event socketID %d ThreadID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, thread_index);
    std::unique_lock<std::mutex> lock(worker_mutexes[thread_index]);
    close_socket_queues[thread_index].push_back(sock);
    lock.unlock();
    worker_notify(worker_conditions[thread_index], worker_mutexes[thread_index], worker_flag_array[thread_index], EPOLLERR);
    return 0;
}

// Hand a new socket off when it belongs to a different worker.
int fire_trans_event(int sock)
{
    int thread_index = get_thread_index(sock);
    lfrp_print_info("%s Tun %s,%d: fire_trans_event socketID %d ThreadID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, thread_index);
    std::unique_lock<std::mutex> lock(worker_mutexes[thread_index]);
    transfer_socket_queues[thread_index].push_back(sock);
    lock.unlock();
    worker_notify(worker_conditions[thread_index], worker_mutexes[thread_index], worker_flag_array[thread_index], lfrp_epoll_custom_trans_event);
    return 0;
}

int fire_heartbeat_event(int sock)
{
    int thread_index = get_thread_index(sock);
    lfrp_print_info("%s Tun %s,%d: fire_heartbeat_event socketID %d ThreadID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, thread_index);
    std::unique_lock<std::mutex> lock(worker_mutexes[thread_index]);
    heartbeat_socket_queues[thread_index].push_back(sock);
    lock.unlock();
    worker_notify(worker_conditions[thread_index], worker_mutexes[thread_index], worker_flag_array[thread_index], lfrp_epoll_custom_heart_beat_event);
    return 0;
}

void set_bus_worker_callbacks(fn_bus_read fn_read, fn_bus_write fn_write, fn_bus_close fn_close, fn_bus_trans fn_trans, fn_bus_post_accept fn_post_accept, fn_bus_timer fn_timer)
{
    fn_bus_read_callback = fn_read;
    fn_bus_write_callback = fn_write;
    fn_bus_close_callback = fn_close;
    fn_bus_trans_callback = fn_trans;
    fn_bus_post_accept_callback = fn_post_accept;
    fn_bus_timer_callback = fn_timer;
}

int close_socket_instance(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (socket_state)
    {
        close_lfrp_socket(socket_state);
        delete socket_state;
    }
    else
    {
        //close(sock);
        add_delay_close(sock);   // Delay close to keep stale events from reaching a reused descriptor.
    }
    return 0;
}

void init_worker_threads()
{
    // Initialize the epoll worker threads.
    unsigned int available_thread_count = std::thread::hardware_concurrency();
    thread_count = available_thread_count;
    //thread_count *= 2;      // Use twice as many threads as CPU cores.
    thread_count = thread_count > 8 ? thread_count / 2 : thread_count;  // TODO: Reduce the worker count for tests that run all programs on one machine.

    worker_flag_array = new int[thread_count];
    memset(worker_flag_array, 0, sizeof(int) * thread_count);
    receive_socket_queues = new std::vector<int>[thread_count];
    send_socket_queues = new std::vector<int>[thread_count];
    close_socket_queues = new std::vector<int>[thread_count];
    transfer_socket_queues = new std::vector<int>[thread_count];
    heartbeat_socket_queues = new std::vector<int>[thread_count];
    sequence_maps = new sequence_map[thread_count];
    worker_threads = new std::thread * [thread_count];
    worker_mutexes = new std::mutex[thread_count];
    worker_conditions = new std::condition_variable[thread_count];
    for (size_t i = 0; i < thread_count; i++)
    {
        worker_threads[i] = new std::thread(epoll_worker, i);
    }

    epoll_fd = epoll_create(5);

    // Create the notification pipe.
    int ret;
    if ((ret = pipe(pipe_fds)) < 0)
    {
        lfrp_print_error("%s Tun %s,%d: create pipe fail: ret %d errno %d\n", get_current_time_string(), __FUNCTION__, __LINE__, ret, errno);
        return;
    }

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = pipe_fds[0];
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, pipe_fds[0], &ev) < 0) {
        lfrp_print_error("%s Tun %s,%d: add pipe to epoll error\n", get_current_time_string(), __FUNCTION__, __LINE__);
        return;
    }

    init_timer(epoll_fd);
}

void exit_worker_threads()
{
    exit_requested = true;
    for (int index = 0; index < thread_count; ++index)
        worker_notify(worker_conditions[index], worker_mutexes[index], worker_flag_array[index], 1);
    for (int index = 0; index < thread_count; ++index)
    {
        worker_threads[index]->join();
        delete worker_threads[index];
    }
    delete[] worker_threads;
    worker_threads = nullptr;
}

void epoll_worker(int index)
{
    while (true)
    {
        worker_wait(worker_conditions[index], worker_mutexes[index], worker_flag_array[index]);
        if (exit_requested)
        {
            return;
        }
        lfrp_print_info("%s %s,%d: epoll_worker worker thread %d with flag 0x%x\n", get_current_time_string(), __FUNCTION__, __LINE__, index, worker_flag_array[index]);

        // The client queues a handoff after accept and a read after epoll registration. Processing live queues could run the read first.
        // Take snapshots in reverse processing order. A handoff and read arriving between snapshots must never let the read run first.
        // Close events also have priority, so snapshot them after the read and write queues.
        std::vector<int> pending_transfers;
        std::vector<int> pending_reads;
        std::vector<int> pending_writes;
        std::vector<int> pending_closes;
        std::vector<int> pending_heartbeats;
        std::unique_lock<std::mutex> lock(worker_mutexes[index]);
        int worker_flag = worker_flag_array[index];
        worker_flag_array[index] = 0;

        if (worker_flag & lfrp_epoll_custom_heart_beat_event)
        {
            pending_heartbeats.insert(pending_heartbeats.end(), heartbeat_socket_queues[index].begin(), heartbeat_socket_queues[index].end());
            heartbeat_socket_queues[index].clear();
        }

        if (worker_flag & EPOLLOUT)
        {
            pending_writes.insert(pending_writes.end(), send_socket_queues[index].begin(), send_socket_queues[index].end());
            send_socket_queues[index].clear();
        }

        if (worker_flag & EPOLLIN)
        { // Check the flag before clearing the queue. fire_read_event may have enqueued a socket without setting the flag yet.
            pending_reads.insert(pending_reads.end(), receive_socket_queues[index].begin(), receive_socket_queues[index].end());
            receive_socket_queues[index].clear();
        }

        if (worker_flag & EPOLLERR)
        {
            pending_closes.insert(pending_closes.end(), close_socket_queues[index].begin(), close_socket_queues[index].end());
            close_socket_queues[index].clear();
        }

        if (worker_flag & lfrp_epoll_custom_trans_event)
        {
            pending_transfers.insert(pending_transfers.end(), transfer_socket_queues[index].begin(), transfer_socket_queues[index].end());
            transfer_socket_queues[index].clear();
        }
        lock.unlock();

        // Process the first batch after the handoff. It may contain data packets. Handle new EPOLLIN data on a later iteration.
        if (worker_flag & lfrp_epoll_custom_trans_event)
        {
            for (size_t i = 0; i < pending_transfers.size(); i++)
            {
                int sock = pending_transfers[i];
                if (fn_bus_trans_callback)
                {
                    fn_bus_trans_callback(index, sock, nullptr);
                }
            }
        }

        // Handle read notifications.
        if (worker_flag & EPOLLIN) // The flag can be checked without locking because only this branch clears it.
        {
            for (size_t i = 0; i < pending_reads.size(); i++)
            {
                int sock = pending_reads[i];
                // A read notification can reach the original worker during handoff. Forward the notification to the assigned worker without reading.
                // The original worker reads the first batch. The service-number worker handles all subsequent reads in order.
                if (get_thread_index(sock) != index)
                { // Forward the read notification to the service-number worker without consuming data.
                    fire_read_event(sock);
                }
                else
                {
                    epoll_read_et(index, sock, fn_bus_read_callback, fn_bus_close_callback);
                }
            }
        }
        /*else */if (worker_flag & EPOLLOUT)
        {
            for (size_t i = 0; i < pending_writes.size(); i++)
            {
                int sock = pending_writes[i];
                if (fn_bus_write_callback)
                {
                    fn_bus_write_callback(index, sock);
                }
            }
        }
        /*else */if (worker_flag & EPOLLERR)
        {
            for (size_t i = 0; i < pending_closes.size(); i++)
            {
                int sock = pending_closes[i];
                if (fn_bus_close_callback)
                {
                    // TODO: A stale close can close a new socket after descriptor reuse. Consider timestamping close events or clearing pending_closes from close_lfrp_socket.
                    // Delayed close is the current workaround. Its timing is local and independent of the network.
                    lfrp_print_info("%s %s,%d: epoll_worker worker thread %d prepare to close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, index, sock);
                    fn_bus_close_callback(index, sock);
                }
            }
        }

        // Handle heartbeat notifications.
        if (worker_flag & lfrp_epoll_custom_heart_beat_event)
        {
            for (size_t i = 0; i < pending_heartbeats.size(); i++)
            {
                int sock = pending_heartbeats[i];
                send_service_heartbeat(sock);
            }
        }
    }
}

int main_epoll(int epoll_fd, socket_handle& listening_socket)
{
    /*
    EPOLLIN indicates the descriptor is readable, including when the peer has shut down cleanly.
    EPOLLOUT indicates the descriptor is writable.
    EPOLLPRI indicates urgent data, such as TCP out-of-band data.
    EPOLLERR indicates an error on the descriptor.
    EPOLLHUP indicates a hangup. A hangup can also surface as EOF from an EPOLLIN read. Remove the event and close the descriptor.
    EPOLLET enables edge-triggered notifications instead of the default level-triggered behavior.
    EPOLLONESHOT delivers one notification. Rearm the descriptor to receive further events.
    */
    /*lfrp_print_error("%s EPOLLIN %x, EPOLLOUT %x, EPOLLPRI %x, EPOLLERR %x, EPOLLRDHUP %x, EPOLLET %x, EPOLLONESHOT %x\n", \
        get_current_time_string(), EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLLERR, EPOLLRDHUP, EPOLLET, EPOLLONESHOT);*/

    int result = 0;
    epoll_event events[lfrp_max_epoll_event];
    // The periodic timer wakes epoll_wait if a worker asks the loop to stop.
    while (!exit_requested)
    {
        int ret = epoll_wait(epoll_fd, events, lfrp_max_epoll_event, -1);
        if (ret < 0)
        {
            lfrp_print_error("epoll_wait failure ret %d error %d\n", ret, errno);
            result = -1;
            break;
        }
        epoll_run_et(epoll_fd, events, ret, listening_socket, fire_read_event, fire_write_event, fire_close_event);
    }
    return result;
}

bool flush_epoll_send_queue(lfrp_socket& socket_state, int header_size, record_type trace_type)
{
    // Tunnel writes start at byte zero. Upstream and visitor writes skip the LFRP
    // header. Track partial progress relative to that starting point in either case.
    send_buffers& queue = socket_state.send_queue;
    int finished = 0;
    for (send_buffer& buffer : queue)
    {
        int offset = header_size + buffer.send_offset;
        if (offset < buffer.byte_length)
        {
            int remaining = buffer.byte_length - offset;
            int sent = send(socket_state.sock, buffer.buffer_ptr + offset, remaining, lfrp_send_flags);
            if (sent > 0 && sent < remaining)
            {
                buffer.send_offset += sent;
                break;
            }
            int error_code = sent == socket_error ? get_last_socket_error() : 0;
            if (sent == socket_error && is_retryable_send_error(error_code))
            {
                break;
            }
            if (trace_type != record_type_unknown)
            {
                record_socket_data(trace_type, socket_state.sock, buffer.buffer_ptr, buffer.byte_length);
            }
            if (sent <= 0)
            {
                lfrp_print_error("%s %s: socket %d send returned %d, error %d\n",
                    get_current_time_string(), __FUNCTION__, socket_state.sock, sent, error_code);
                return false;
            }
        }

        delete[] buffer.buffer_ptr;
        buffer.buffer_ptr = nullptr;
        ++finished;
    }

    // Keep the first unfinished buffer and its offset for the next writable event.
    delete_buffer_items(queue, finished);
    return true;
}

bool epoll_move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket)
{
    bool send_to_destination = false;
    if (source_socket->buffered_length >= source_socket->packet_length && source_socket->packet_length > 0)
    {
        if (destination_socket)
        {
            send_buffer buf;
            buf.byte_length = source_socket->packet_length;
            buf.buffer_ptr = new char[source_socket->packet_length];
            fetch_one_packet(source_socket, buf.buffer_ptr);
            destination_socket->send_queue.push_back(buf);
            //pair.visitor_side->Op = lfrp_op_write;
            send_to_destination = true;

            int type_code, payload_packet_length, socket_id, sequence;
            get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
            lfrp_print_info("%s %s,%d: socketID %d trans pack from sockID %d to sockID %d type %d size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, \
                socket_id, source_socket->sock, destination_socket->sock, type_code, payload_packet_length, sequence);

            // Forward multiple buffered packets in one pass.
            parse_packet_header(source_socket);
            if (source_socket->type_code >= packet_type_data_begin && source_socket->type_code <= packet_type_data_end)
            {
                //move_send_packet(source_socket, destination_socket); // nop
            }
            else if (source_socket->type_code >= packet_type_tunnel_begin && source_socket->type_code <= packet_type_tunnel_end)
            {
                //move_send_packet(source_socket, destination_socket); // nop
            }
            else if (source_socket->type_code == packet_type_heartbeat)
            { // Consume any intervening heartbeat and continue.
                drop_one_packet(source_socket);
                parse_packet_header(source_socket);
                //move_send_packet(source_socket, destination_socket); // nop
            }
        }
    }
    return send_to_destination;
}

int get_next_sequence(int index, sequence_kind type_code, int socket_id)
{
    // Invalid and newly established connections have sequence number zero.
    if (socket_id == invalid_socket)
    {
        return 0;
    }

    int result_sequence = 0;
    sequence_map::iterator iter = sequence_maps[index].find(socket_id);
    if (iter == sequence_maps[index].end())
    {
        int sequence_start = 0;
        if (type_code == seq_client)
        {
            sequence_start = lfrp_seq_client_beg;
        }
        else
        {
            sequence_start = lfrp_seq_server_beg;
        }
        result_sequence = sequence_start;
        sequence_maps[index].insert(std::make_pair(socket_id, sequence_start + 1));
    }
    else
    {
        result_sequence = iter->second;
        iter->second++;
    }
    return result_sequence;
}

void remove_sequence_key(int index, int socket_id)
{
    sequence_map::iterator iter = sequence_maps[index].find(socket_id);
    if (iter != sequence_maps[index].end())
    {
        sequence_maps[index].erase(iter);
    }
}


/*
*  Connection management for client and server sockets connecting to the tunnel.
*/
static std::vector<int> service_numbers;

int service_for_client_socket(int sock)
{
    return service_numbers[abs(sock) % service_numbers.size()];
}


static std::vector<std::string> split_string(const std::string& str, char delim)
{
    std::size_t previous = 0;
    std::size_t current = str.find(delim);
    std::vector<std::string> elems;
    while (current != std::string::npos) {
        if (current > previous) {
            elems.push_back(str.substr(previous, current - previous));
        }
        previous = current + 1;
        current = str.find(delim, previous);
    }
    if (previous != str.size()) {
        elems.push_back(str.substr(previous));
    }
    return elems;
}

void configure_service_numbers(const std::vector<std::string>& ranges)
{
    for (const auto& range_list : ranges)
    {
        for (const auto& range : split_string(range_list, ','))
        {
            const auto bounds = split_string(range, '-');
            if (bounds.size() > 1)
            {
                const int first = atoi(bounds[0].c_str());
                const int last = atoi(bounds[1].c_str());
                for (int64_t service = first; service <= last; ++service)
                    service_numbers.push_back(static_cast<int>(service));
            }
            else if (!bounds.empty())
            {
                service_numbers.push_back(atoi(bounds[0].c_str()));
            }
        }
    }
    if (service_numbers.empty())
    {
        for (int service = 0; service < lfrp_default_epoll_service_num; ++service)
            service_numbers.push_back(service);
    }
}
static std::vector<int> pending_service_connections;
static std::condition_variable cv_connect;
static std::mutex mtx_connect;
static int connect_flag = 0;
void connect_worker(std::string host, int port)
{
    const char* ip_addr = host.c_str();
    pending_service_connections = service_numbers;
    while (true)
    {
        worker_wait(cv_connect, mtx_connect, connect_flag);
        if (exit_requested)
        {
            return;
        }
        lfrp_print_info("%s %s,%d: connect_worker thread process %d connect count\n", get_current_time_string(), __FUNCTION__, __LINE__, pending_service_connections.size());
        connect_flag = 0;

        std::unique_lock<std::mutex> lock(mtx_connect);
        std::vector<int> pending_connection_batch = pending_service_connections;
        pending_service_connections.clear();
        lock.unlock();

        for (size_t i = 0; i < pending_connection_batch.size(); i++)
        {
            int service_num = pending_connection_batch[i];
            struct sockaddr_in client_service;
            int result = 0;
            int sock = invalid_socket;
            lfrp_socket* socket_state = new lfrp_socket;
            if (socket_state)
            {
                socket_state->service_number = service_num;
                if (pre_connect_socket(socket_state->sock, ip_addr, port) != 0)
                {
                    lfrp_print_error("%s connect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
                    delete socket_state;
                }
                else
                {
                    lfrp_print_info("%s %s,%d: connect_worker connect SocketID %d ServiceNumber %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock, socket_state->service_number);
                    // Publish the socket in the global state first.
                    sock = socket_state->sock;
                    add_sock_to_instance_map(sock, socket_state);    // Publish the socket state before the write callback can run.
                    set_service_number(sock, service_num);
                    set_socket_by_service_number(service_num, sock);         // Register the service-to-socket mapping for reconnects before the write callback can run.

                    // Start the connection.
                    int result = process_connect_socket(socket_state->sock, ip_addr, port);
                    result = epoll_post_connect_socket(epoll_fd, socket_state->sock, ip_addr, port, result);
                    if (result < 0)
                    {
                        lfrp_print_error("%s %s,%d: epoll_post_connect_socket error: %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                        set_socket_by_service_number(service_num, invalid_socket);
                        close_lfrp_socket(socket_state);
                        delete socket_state;
                        sock = invalid_socket;
                    }
                    else
                    {
                        fire_trans_event(sock);                   // Queue the handoff even if a write-ready notification arrives first.
                    }
                }
            }

            if (sock == invalid_socket)
            {
                //fire_connect_event(service_num);
                add_delayed_reconnect(service_num);
            }
        }
    }
}
int fire_connect_event(int service_num)
{
    if (service_num != -1)
    {
        std::unique_lock<std::mutex> lock(mtx_connect);
        pending_service_connections.push_back(service_num);
        lock.unlock();
    }
    worker_notify(cv_connect, mtx_connect, connect_flag, 1);

    return 0;
}

int add_delayed_reconnect(int service_num)
{
    std::unique_lock<std::mutex> lock(mtx_re_connect);
    const unsigned int now_seconds = get_current_seconds();
    std::map<int, unsigned int>::iterator iter = map_service_num_to_time.find(service_num);
    if (iter != map_service_num_to_time.end())
    {
        iter->second = now_seconds;
    }
    else
    {
        map_service_num_to_time.insert(std::make_pair(service_num, now_seconds));
    }
    return 0;
}

int fire_delayed_reconnect()
{
    std::vector<int> ready_services;

    {
        // Keep young requests queued across timer ticks. Extract ready requests
        // under the lock, then notify the connection worker after releasing it.
        std::lock_guard<std::mutex> lock(mtx_re_connect);
        const unsigned int now_seconds = get_current_seconds();
        for (auto iter = map_service_num_to_time.begin(); iter != map_service_num_to_time.end();)
        {
            if (now_seconds - iter->second < 5)
            {
                ++iter;
                continue;
            }
            ready_services.push_back(iter->first);
            iter = map_service_num_to_time.erase(iter);
        }
    }

    for (int service_num : ready_services)
        fire_connect_event(service_num);

    return 0;
}

int add_delay_close(int sock)
{
    unsigned int now_seconds = get_current_seconds();
    lfrp_print_info("%s %s,%d: add delay close socketID %d at second %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, now_seconds);
    std::unique_lock<std::mutex> lock(mtx_delay_close);
    std::map<int, unsigned int>::iterator iter = map_close_sock_to_time.find(sock);
    if (iter != map_close_sock_to_time.end())
    {
        iter->second = now_seconds;
    }
    else
    {
        map_close_sock_to_time.insert(std::make_pair(sock, now_seconds));
    }
    return 0;
}

int fire_delay_close()
{
    unsigned int now_seconds = get_current_seconds();
    // Find sockets whose delayed close is due.
    std::vector<int> socket_queue;
    std::unique_lock<std::mutex> lock(mtx_delay_close);
    for (std::map<int, unsigned int>::iterator iter = map_close_sock_to_time.begin(); iter != map_close_sock_to_time.end(); iter++)
    {
        // Keep the delay short so descriptors can be reused promptly.
        // TODO: Tune the delay for system load. A busy system may need a longer delay.
        // Stale events can affect a reused descriptor. Event timestamps could distinguish them, but delayed close is simpler.
        if (now_seconds - iter->second >= lfrp_delay_close_second)
        {
            socket_queue.push_back(iter->first);
        }
    }

    for (std::vector<int>::iterator iter = socket_queue.begin(); iter != socket_queue.end(); iter++)
    {
        std::map<int, unsigned int>::iterator iter_map = map_close_sock_to_time.find(*iter);
        if (iter_map != map_close_sock_to_time.end())
        {
            map_close_sock_to_time.erase(iter_map);
        }
    }
    lock.unlock();

    // Close sockets on the main thread for now. Revisit this if it becomes a bottleneck.
    for (std::vector<int>::iterator iter = socket_queue.begin(); iter != socket_queue.end(); iter++)
    {
        lfrp_print_info("%s %s,%d: add delay close socketID %d at second %d\n", get_current_time_string(), __FUNCTION__, __LINE__, *iter, now_seconds);
        close(*iter);
    }

    return 0;
}

void init_timer(int epoll_fd)
{
    // Create a timer file descriptor.
    //timer_fd = timerfd_create(CLOCK_REALTIME, 0);
    timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    if (timer_fd < 0) {
        perror("timerfd_create error");
        exit(1);
    }

    // Set the timer expiration.
    struct itimerspec ts;
    ts.it_value.tv_sec = 1;
    ts.it_value.tv_nsec = 0;
    ts.it_interval.tv_sec = 1; // Set the repeat interval.
    ts.it_interval.tv_nsec = 0;
    timerfd_settime(timer_fd, 0, &ts, NULL);

    // Register the timer descriptor with epoll.
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.fd = timer_fd;
    epoll_ctl(epoll_fd, EPOLL_CTL_ADD, timer_fd, &ev);
}

int common_timer()
{
    // Read timerfd to clear its readiness. Linux reports how many intervals passed
    // since the last read, which can exceed one if the polling thread was busy.
    uint64_t exp = 0;
    int ret = read(timer_fd, &exp, sizeof(uint64_t));
    if (ret != sizeof(uint64_t))
    {
        lfrp_print_error("%s %s,%d: common_timer error\n", get_current_time_string(), __FUNCTION__, __LINE__);
    }
    else
    {
        lfrp_print_info("%s %s,%d: common_timer %lu\n", get_current_time_string(), __FUNCTION__, __LINE__, exp);
    }

    fire_delayed_reconnect();
    fire_delay_close();
    return 0;
}

int send_service_heartbeat(int sock)
{
    int service_num = get_service_number(sock);
    int service_socket = get_socket_by_service_number(service_num);
    if (service_socket == sock)
    { // Send tunnel heartbeats.
        lfrp_socket* socket_ptr = get_sock_from_instance_map(sock);
        if (socket_ptr)
        {
            send_buffer buf;
            make_heartbeat_packet(buf);
            queue_wire_packet(*socket_ptr, buf);
            fire_write_event(sock);
        }
    }

    return 0;
}


void close_business_socket(int index, lfrp_socket* socket_state)
{
    remove_sequence_key(index, socket_state->sock);
    close_lfrp_socket(socket_state);
}

void close_lfrp_socket(lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
        return;
    lfrp_print_info("%s %s,%d: close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);

    epoll_delete_event(epoll_fd, socket_state->sock, lfrp_default_epoll_stat);
    set_service_number(socket_state->sock, -1);
    remove_sock_from_instance_map(socket_state->sock);

    // TODO: Clear queued worker events before closing a descriptor so reuse cannot dispatch a stale read or write to another socket.
    // A worker checks ownership before processing an event. A concurrent handoff after this check can still assign the socket elsewhere.
    add_delay_close(socket_state->sock);   // Delay close to keep stale events from reaching a reused descriptor.

    socket_state->clear_buffer();
    socket_state->sock = invalid_socket;
}
