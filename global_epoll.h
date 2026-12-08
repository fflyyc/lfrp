#ifndef lfrp_global_epoll_h
#define lfrp_global_epoll_h

#include <iostream>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <vector>
#include <thread>
#include <mutex>
#include <shared_mutex>
#include <condition_variable>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/types.h>      
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/epoll.h>
#include <pthread.h>
#include <sys/sysinfo.h>
#include <sys/resource.h>
#endif

#ifndef _WIN32
#define lfrp_use_epoll

// 配置断开事件EPOLLRDHUP，配置EPOLLONESHOT避免多触发
#define lfrp_default_epoll_stat  (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLRDHUP | EPOLLET /*| EPOLLONESHOT*/)
#define lfrp_listen_epoll_stat (EPOLLIN /*| EPOLLOUT | EPOLLERR | EPOLLRDHUP | EPOLLET | EPOLLONESHOT*/)     // Listen入股边缘触发，一次有多条就一个事件accept会丢失剩余
// EPOLLIN 1, EPOLLOUT 4, EPOLLPRI 2, EPOLLERR 8, EPOLLRDHUP 2000, EPOLLET 80000000, EPOLLONESHOT 40000000
#define lfrp_epoll_custom_trans_event    (EPOLLERR << 2)     // 仅用于自定义中转到工作线程使用
#define lfrp_epoll_custom_heart_beat_event (EPOLLERR << 4)   // 仅用于自定义中转到工作线程使用
#define lfrp_max_file_number     100*1024  // 进程最大文件数
#define lfrp_max_epoll_event     20000  // EPOLL事件数

#define lfrp_op_trans 0x80	//定义结构体用于储存通信信息

#define lfrp_delay_close_second      5   // 延迟关闭socket避免快速复用影响业务

#define lfrp_default_epoll_service_num   16  // 在阿里云海外服务做lfrp_tunnel时，会有明显的丢包，导致整个ServiceNum通道重连，分多点减少影响
#endif

#ifdef lfrp_use_epoll
#include "global.h"

extern int epoll_fd;
extern int thread_count;
extern bool exit_requested;
extern int pipe_fds[2];
typedef std::shared_lock<std::shared_mutex> read_lock; // 读锁
typedef std::lock_guard<std::shared_mutex> write_lock; // 写锁

typedef int (*fn_read)(int index, int sock, char* buffer_ptr, int count);
typedef int (*fn_close)(int index, int sock);
typedef int (*fn_epoll_read)(int sock);
typedef int (*fn_epoll_write)(int sock);
typedef int (*fn_epoll_close)(int sock);
void worker_wait(std::condition_variable& cv_wait, std::mutex& mtx_wait, int& worker_flag);
void worker_notify(std::condition_variable& cv_wait, std::mutex& mtx_wait, int& worker_flags, int added_flag);
void epoll_read_et(int thread_index, int socket_fd, fn_read cb_read, fn_close cb_close);
void epoll_add_event(int epoll_fd, int fd, int state);
void epoll_delete_event(int epoll_fd, int fd, int state);
void epoll_init();
int epoll_connect_socket(socket_handle epoll_fd, socket_handle& connecting_socket, const char* ip_address, int port);
int epoll_post_connect_socket(socket_handle epoll_fd, socket_handle& connecting_socket, const char* ip_address, int port, int result);
int epoll_listen_socket(socket_handle epoll_fd, socket_handle& listening_socket, const char* ip_address, int port);
void epoll_run_et(int epoll_fd, epoll_event* events, int event_count, socket_handle& listen_fd, fn_epoll_read cb_read, fn_epoll_write cb_write, fn_epoll_close cb_close);

void add_sock_to_instance_map(int sock, lfrp_socket* socket_state);
void remove_sock_from_instance_map(int sock);
lfrp_socket* get_sock_from_instance_map(int sock);


typedef int (*fn_bus_read)(int index, int sock, char* buffer_ptr, int count);
typedef int (*fn_bus_write)(int index, int sock);
typedef int (*fn_bus_close)(int index, int sock);
typedef int (*fn_bus_trans)(int index, int sock, lfrp_socket* socket_state);
typedef int (*fn_bus_post_accept)(lfrp_socket* socket_state);
typedef int (*fn_bus_timer)();
int get_first_socket(std::vector<int>& socket_queue, std::mutex& mtx);
void move_socket_vec(std::vector<int>& destination_sockets, std::vector<int>& source_sockets, std::mutex& mtx);
int get_thread_index_by_num(int number);
int get_thread_index(int sock);
int get_service_number(int sock);
void set_service_number(int sock, int service_num);
int get_socket_by_service_number(int service_num);				// Cli和Svr的ServiceNumber分别对应一个sock
void set_socket_by_service_number(int service_num, int sock);	// Cli和Svr的ServiceNumber分别对应一个sock
std::vector<int> get_active_service_sockets();             // 获取所有SN的Sock，用于比如发送心跳
int fire_read_event(int sock);					// 读事件
int fire_write_event(int sock);					// 写事件
int fire_close_event(int sock);					// 异常关闭事件
int fire_trans_event(int sock);					// 转换事件，都是socket刚连接好后，或者刚收到第一组包时需要转到对应线程处理
int fire_heartbeat_event(int sock);                    // 发送心跳事件
int close_socket_instance(int index, int sock);
int add_delay_close(int sock);                    // 延迟几秒关闭，避免socket快速复用，而部分内存没及时清掉
int fire_delay_close();
void set_bus_worker_callbacks(fn_bus_read fn_read, fn_bus_write fn_write, fn_bus_close fn_close, fn_bus_trans fn_trans, fn_bus_post_accept fn_post_accept, fn_bus_timer fn_timer);
void init_worker_threads();
void exit_worker_threads();
void epoll_worker(int index);
int main_epoll(int epoll_fd, socket_handle& listening_socket);

bool epoll_move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
int get_next_sequence(int index, sequence_kind type_code, int socket_id);
void remove_sequence_key(int index, int socket_id);

/*
*  connect相关，指的是Cli和Svr连接Tun部分的connect管理
*/
#define lfrp_make_socket_map_key(x,y) (((int64_t)x << 32) + y)
extern std::vector<int> service_numbers;
void connect_worker(const char* ip_addr, int port);
int fire_connect_event(int service_num);
int add_delayed_reconnect(int service_num);         // 添加延迟连接
int fire_delayed_reconnect();                       // 发送延迟连接

// 定时器相关
void init_timer(int epoll_fd);
int common_timer();                // 处理延迟重连、sock句柄延迟关闭

int send_service_heartbeat(int sock);

// pipe相关
#define lfrp_pipe_op_add_epoll   1
#define lfrp_pipe_op_del_epoll   2
struct epoll_pipe_data
{
    int op;
    int fd;
};
#endif // lfrp_use_epoll

#endif // lfrp_global_epoll_h
