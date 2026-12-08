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

// 管道用于同步epoll的add和del到主线程
static int pipe_fds[2] = {-1};

// 定时器描述符
static int timer_fd = -1;

// 全局sock对实例的映射字典
static std::shared_mutex mtx_sock_to_instance;
static std::map<int, lfrp_socket*> map_sock_to_class;

// 工作线程同步事件相关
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

// 业务回调
static fn_bus_read fn_bus_read_callback = nullptr;
static fn_bus_write fn_bus_write_callback = nullptr;
static fn_bus_close fn_bus_close_callback = nullptr;
static fn_bus_trans fn_bus_trans_callback = nullptr;
static fn_bus_post_accept fn_bus_post_accept_callback = nullptr;
static fn_bus_timer fn_bus_timer_callback = nullptr;

// sock到serverNumber的字典
static std::shared_mutex mtx_sock_to_svr_num;
static std::map<int, int> map_sock_to_service_num;

// 重连相关
static std::mutex mtx_re_connect;
static std::map<int, unsigned int>  map_service_num_to_time;        // 发送重连时间，收到新的会更新时间
// 关闭相关
static std::mutex mtx_delay_close;
static std::map<int, unsigned int>  map_close_sock_to_time;        // 发送重连时间，收到新的会更新时间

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
    /* 设置每个进程允许打开的最大文件数 */
    struct rlimit rt;
    rt.rlim_max = rt.rlim_cur = lfrp_max_file_number;
    if (setrlimit(RLIMIT_NOFILE, &rt) == -1) {
        lfrp_print_error("setrlimit error");
        exit(1);
    }
}

// 先connect再添加epoll监听，不确定在快速连接时是否会错过事件，推荐使用pre_connect_socket、process_connect_socket、epoll_post_connect_socket组合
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
    { // et模式一直读到EAGAIN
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
    lfrp_print_info("%s %s,%d: epoll_read_et thread %d begin\n", get_current_time_string(), __FUNCTION__, __LINE__, index);
    char buf[lfrp_recv_buffer_size];
    while (1)
    { // et模式一直读到EAGAIN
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

//ET工作模式
void epoll_run_et(int epoll_fd, epoll_event* events, int event_count, socket_handle& listen_fd, fn_epoll_read cb_read, fn_epoll_write cb_write, fn_epoll_close cb_close)
{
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

                /* 非阻塞式连接 */
                int flags;
                flags = fcntl(connection_fd, F_GETFL, NULL);
                int operation_result = fcntl(connection_fd, F_SETFL, flags | O_NONBLOCK);

                lfrp_print_info("%s Tun %s,%d: accept new socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, connection_fd);
                // todo, 新socket实例放主线程这里会影响速度，Tun改到放到read里，但是要管理新连接不发请求的关掉，避免攻击；Cli的Accept需要注意，改的时候也要处理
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
        { // 收到pipe
            if (events[i].events & EPOLLIN)
            {
                epoll_read_et_pipe(0, socket_fd, pipe_read, pipe_close);
            }
        }
        else if (socket_fd == timer_fd)
        {
            // 1秒定时器触发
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
            //else //  EPOLLRDHUP | EPOLLERR 等都认为关闭
            if ((events[i].events & EPOLLRDHUP) || (events[i].events & EPOLLERR))
            { // todo，综合关闭的状态去释放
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
    int thread_index = get_thread_index_by_num(sock); // 新请求按模确定工作线程
    read_lock lock_sock(mtx_sock_to_svr_num);
    std::map<int, int>::iterator iter = map_sock_to_service_num.find(sock);
    if (iter != map_sock_to_service_num.end())
    {
        thread_index = get_thread_index_by_num(iter->second); // 有服务号的，按照服务号配对，这样成对操作无需加锁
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
        service_num = iter->second; // 有服务号的，按照服务号配对，这样成对操作无需加锁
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

// sock到serverNumber的字典
static std::shared_mutex mtx_svr_num_to_sock;
static std::map<int, int> map_svr_num_to_sock;
int get_socket_by_service_number(int service_num)
{
    int sock = -1;
    read_lock lock_sock(mtx_svr_num_to_sock);
    std::map<int, int>::iterator iter = map_svr_num_to_sock.find(service_num);
    if (iter != map_svr_num_to_sock.end())
    {
        sock = iter->second; // 有服务号的，按照服务号配对，这样成对操作无需加锁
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

// 运行于主线程，分配socket到对应线程处理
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

// 运行于主线程，是水平触发；运行于工作线程，是有数据要发送了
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

// 用于新socket线程不对应时，在工作线程转线程时使用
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
        add_delay_close(sock);   // 延迟关闭，避免太早复用事件错乱
    }
    return 0;
}

void init_worker_threads()
{
    // 初始化epooll工作线程相关
    unsigned int available_thread_count = std::thread::hardware_concurrency();
    thread_count = available_thread_count;
    //thread_count *= 2;      // 2倍CPU核数的线程
    thread_count = thread_count > 8 ? thread_count / 2 : thread_count;  // todo, 测试时所有程序在一台机器上，减少线程数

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

    // 创建管道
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

        // 针对Cli在accept后FireTrans，在AddEpoll后FireRead，有顺序要求，如果不拷贝出来，在前一个EPOLLIN处理中会循环取了Read先做，再下一个循环做trans不对
        // 所以当此循环只处理已收到的内容，且跟循环处理倒序拷贝，避免拷贝完trans队列后read队列前，同时写入一个trans和read，致使read被先执行了
        // Close具有优先权，所有也比读写晚拷贝，跟trans优先一样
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
        { // 加上条件，避免fire_read_event时先加入SockAry还没设置flag，进入此函数会清掉了SockAry，但实际由于没有flag并没执行，导致丢失事件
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

        // 收了第一组包后转过来，需要把第一组包处理完，可能包含数据包，在后续循环再处理EPOLLIN读新数据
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

        // 收到读消息
        if (worker_flag & EPOLLIN) // 这里可以不用锁判断，因为只有这个条件里面才会清除标志
        {
            for (size_t i = 0; i < pending_reads.size(); i++)
            {
                int sock = pending_reads[i];
                // 新连接正在转对应线程处理，但一开始按照socketID对应的线程还收到触发了，不要收数据，直接转到对应线程
                // 因为只会在socketID线程分配好，再次进入时不收数据，就不会影响ServiceNumber工作线程的接收顺序，即第一批包只在socketID线程收完，后续都换SN线程收
                if (get_thread_index(sock) != index)
                { // 直接中转读触发状态到SN对应线程，未读数据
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
                    // todo, socket复用读写问题不大，但是复用close就会导致新实例被关闭，这个关闭事件要带时间？需要上面带回调把读写中close_lfrp_socket的时候清除pending_closes中的？
                    // 现在只能靠延迟关闭，至少不用走网络链路，时间还可控点
                    lfrp_print_info("%s %s,%d: epoll_worker worker thread %d prepare to close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, index, sock);
                    fn_bus_close_callback(index, sock);
                }
            }
        }

        // 收到心跳事件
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
    EPOLLIN ：表示对应的文件描述符可以读（包括对端socket_handle正常关闭）；
    EPOLLOUT：表示对应的文件描述符可以写；
    EPOLLPRI：表示对应的文件描述符有紧急的数据可读（这里应该表示有带外数据到来）；
    EPOLLERR：表示对应的文件描述符发生错误；
    EPOLLHUP：表示对应的文件描述符被挂断；很多系统检测不到，使用EPOLLIN，read返回0，删除掉事件，关闭close(fd);
    EPOLLET： 将EPOLL设为边缘触发(Edge Triggered)模式，这是相对于水平触发(Level Triggered)来说的。
    EPOLLONESHOT：只监听一次事件，当监听完这次事件之后，如果还需要继续监听这个socket的话，需要再次把这个socket加入到EPOLL队列里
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

            // 如果源有多个数据包，一次转过去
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
            { // 中间如果有心跳包，取掉包进下一个循环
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
    // 无效连接或者刚开始连接Seq都为0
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
*  connect相关，指的是Cli和Svr连接Tun部分的connect管理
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
                    // 先把sock放到全局环境
                    sock = socket_state->sock;
                    add_sock_to_instance_map(sock, socket_state);    // 添加到实例，这里务必比server_write先完成
                    set_service_number(sock, service_num);
                    set_socket_by_service_number(service_num, sock);         // 设置SN到sock用于管理重连，这里务必比server_write先完成

                    // 实际连接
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
                        fire_trans_event(sock);                   // 等待可写后，避免可写先完成，这里发个事件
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
    unsigned int now_seconds = get_current_seconds();
    std::unique_lock<std::mutex> lock(mtx_re_connect);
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
    unsigned int now_seconds = get_current_seconds();
    // 找出超过5秒的重连
    std::unique_lock<std::mutex> lock(mtx_re_connect);
    std::map<int, unsigned int> map_tmp = map_service_num_to_time;
    for (std::map<int, unsigned int>::iterator iter = map_service_num_to_time.begin(); iter != map_service_num_to_time.end(); iter++)
    {
        if (now_seconds - iter->second >= 5)
        {
            map_tmp.insert(std::make_pair(iter->first, iter->second));
        }
    }

    for (std::map<int, unsigned int>::iterator iter = map_tmp.begin(); iter != map_tmp.end(); iter++)
    {
        std::map<int, unsigned int>::iterator iter_tmp = map_service_num_to_time.find(iter->first);
        if (iter_tmp != map_service_num_to_time.end())
        {
            map_service_num_to_time.erase(iter_tmp);
        }
    }
    lock.unlock();

    for (std::map<int, unsigned int>::iterator iter = map_tmp.begin(); iter != map_tmp.end(); iter++)
    {
        fire_connect_event(iter->first);
    }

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
    // 找出超过3秒的关闭sock句柄
    std::vector<int> socket_queue;
    std::unique_lock<std::mutex> lock(mtx_delay_close);
    for (std::map<int, unsigned int>::iterator iter = map_close_sock_to_time.begin(); iter != map_close_sock_to_time.end(); iter++)
    {
        // 延迟几秒即可，太长影响socket复用
        // todo, 这个时间需要根据系统空闲度确定，如果太堵需要设置较高；
        // 复用主要影响是老sock事件比如close影响新的导致关闭，可以通过事件加时间来区分，但目前通过延迟关闭也可以简单点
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

    // 先主线程直接关闭，后续再考虑性能优化
    for (std::vector<int>::iterator iter = socket_queue.begin(); iter != socket_queue.end(); iter++)
    {
        lfrp_print_info("%s %s,%d: add delay close socketID %d at second %d\n", get_current_time_string(), __FUNCTION__, __LINE__, *iter, now_seconds);
        close(*iter);
    }

    return 0;
}

void init_timer(int epoll_fd)
{
    // 创建一个定时器文件描述符
    //timer_fd = timerfd_create(CLOCK_REALTIME, 0);
    timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    if (timer_fd < 0) {
        perror("timerfd_create error");
        exit(1);
    }

    // 设置定时器的超时时间
    struct itimerspec ts;
    ts.it_value.tv_sec = 1;
    ts.it_value.tv_nsec = 0;
    ts.it_interval.tv_sec = 1; //时间间隔
    ts.it_interval.tv_nsec = 0;
    timerfd_settime(timer_fd, 0, &ts, NULL);

    // 将定时器文件描述符加入到epoll监听列表中
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.fd = timer_fd;
    epoll_ctl(epoll_fd, EPOLL_CTL_ADD, timer_fd, &ev);
}

int common_timer()
{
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
    { // 处理通道心跳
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

    // todo, 关闭socket前需要清楚worker线程的待做buf，否则复用socket句柄会变成另外的消息，会触发误读写失败？
    // 最主要问题是运行错线程导致锁失败，目前是靠事件处理前再判断一次线程是否正确，这个无法从逻辑上保证，可能检测后再加入其他线程了
    add_delay_close(socket_state->sock);   // 延迟关闭，避免太早复用事件错乱

    socket_state->clear_buffer();
    socket_state->sock = invalid_socket;
}
