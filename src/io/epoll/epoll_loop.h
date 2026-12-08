#pragma once

#include <sys/epoll.h>

#include "core/logging.h"

// Use EPOLLRDHUP for peer disconnects and EPOLLONESHOT to prevent repeated notifications.
#define lfrp_default_epoll_stat  (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLRDHUP | EPOLLET /*| EPOLLONESHOT*/)
#define lfrp_listen_epoll_stat (EPOLLIN /*| EPOLLOUT | EPOLLERR | EPOLLRDHUP | EPOLLET | EPOLLONESHOT*/)     // Use level-triggered listen events. With edge-triggered events, accepting one connection can leave others pending without another notification.
// EPOLLIN 1, EPOLLOUT 4, EPOLLPRI 2, EPOLLERR 8, EPOLLRDHUP 2000, EPOLLET 80000000, EPOLLONESHOT 40000000
#define lfrp_epoll_custom_trans_event    (EPOLLERR << 2)     // Custom handoff event for worker threads.
#define lfrp_epoll_custom_heart_beat_event (EPOLLERR << 4)   // Custom heartbeat event for worker threads.
#define lfrp_max_file_number     100*1024  // Maximum number of open files per process.
#define lfrp_max_epoll_event     20000  // Maximum number of epoll events.

#define lfrp_op_trans 0x80	// Operation code for transferring socket information.

#define lfrp_delay_close_second      5   // Delay socket close to keep immediate descriptor reuse from affecting active work.

#define lfrp_default_epoll_service_num   16  // Packet loss observed on overseas Alibaba Cloud tunnel hosts caused entire service tunnels to reconnect. Spread connections across more service numbers to limit the impact.

#include "io/sequence_state.h"
#include "io/socket_state.h"

#include <condition_variable>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

extern int epoll_fd;
extern int thread_count;
bool epoll_stop_requested();
void request_epoll_stop();
typedef std::shared_lock<std::shared_mutex> read_lock; // Shared read lock.
typedef std::lock_guard<std::shared_mutex> write_lock; // Exclusive write lock.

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
int get_socket_by_service_number(int service_num);				// Each client and server service number maps to its own socket.
void set_socket_by_service_number(int service_num, int sock);	// Each client and server service number maps to its own socket.
std::vector<int> get_active_service_sockets();             // Get active service sockets for operations such as sending heartbeats.
int fire_read_event(int sock);					// Queue a read event.
int fire_write_event(int sock);					// Queue a write event.
int fire_close_event(int sock);					// Queue an abnormal close event.
int fire_trans_event(int sock);					// Hand off a newly connected socket or one that has just received its first batch of packets.
int fire_heartbeat_event(int sock);                    // Queue a heartbeat event.
int close_socket_instance(int index, int sock);
void close_business_socket(int index, lfrp_socket* socket_state);
int add_delay_close(int sock);                    // Delay close so the descriptor cannot be reused while old state is still being cleaned up.
int fire_delay_close();
void set_bus_worker_callbacks(fn_bus_read fn_read, fn_bus_write fn_write, fn_bus_close fn_close, fn_bus_trans fn_trans, fn_bus_post_accept fn_post_accept, fn_bus_timer fn_timer);
void init_worker_threads();
void exit_worker_threads();
void epoll_worker(int index);
int main_epoll(int epoll_fd, socket_handle& listening_socket);

bool epoll_move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
// A pending queue is retried on the next writable event. False means the socket must close.
bool flush_epoll_send_queue(lfrp_socket& socket_state, int header_size = 0,
    record_type trace_type = record_type_unknown);
int get_next_sequence(int index, sequence_kind type_code, int socket_id);
void remove_sequence_key(int index, int socket_id);

/*
*  Connection management for client and server sockets connecting to the tunnel.
*/
#define lfrp_make_socket_map_key(x,y) (((int64_t)x << 32) + y)
int service_for_client_socket(int sock);
void connect_worker(std::string host, int port);
int fire_connect_event(int service_num);
int add_delayed_reconnect(int service_num);         // Schedule a delayed reconnect.
int fire_delayed_reconnect();                       // Dispatch due reconnects.

// Timer handling.
void init_timer(int epoll_fd);
int common_timer();                // Process delayed reconnects and socket closes.

int send_service_heartbeat(int sock);

// Worker notification pipe.
#define lfrp_pipe_op_add_epoll   1
#define lfrp_pipe_op_del_epoll   2
struct epoll_pipe_data
{
    int op;
    int fd;
};

void configure_service_numbers(const std::vector<std::string>& ranges);
