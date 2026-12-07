#ifndef lfrp_global_h
#define lfrp_global_h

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

using socket_handle = SOCKET;
using socket_event_mask = DWORD;
constexpr socket_handle invalid_socket = INVALID_SOCKET;
constexpr int socket_error = SOCKET_ERROR;
constexpr int socket_no_error = NO_ERROR;
inline int get_last_socket_error() { return WSAGetLastError(); }
#define lfrp_sleep Sleep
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

using socket_handle = int;
using socket_event_mask = unsigned int;
constexpr int socket_error = -1;
constexpr socket_handle invalid_socket = static_cast<socket_handle>(-1);
constexpr int socket_no_error = 0;

extern int get_last_socket_error();
#define lfrp_sleep   sleep
#define max(a,b)            (((a) > (b)) ? (a) : (b))
#define nullptr     0
#endif

/*******************************************************
* 1.本程序为专用AES，只用一个全局key加密
* 2.本程序一律采用fill模式，解包时自动按填充的折算
* 3.本程序跟lfrp_tunnel相关的数据流完全加密，不留数据头，避免被检测头
********************************************************/
#define lfrp_use_aes

#define lfrp_local_ip "127.0.0.1"
#define lfrp_default_backlog 10240   //128     // backlog太小会导致队列满而使得一些请求被丢弃
#define lfrp_max_io_pend 10
#define lfrp_op_read 0x10
#define lfrp_op_write 0x20//定义结构体用于储存通信信息，注意EPOLL复用了这个标志位做trans
#define lfrp_magic_number 0xFEEFFEEF
#define lfrp_seq_client_beg  10000
#define lfrp_seq_server_beg  1000000

#define lfrp_print_socket_error(e) fprintf(stderr,"\n[Server]%s 执行失败: %d\n",e,get_last_socket_error())

//#define lfrp_record_socket_data  // 是否记录socket收发的数据
#define lfrp_log_to_file
#ifdef lfrp_log_to_file
    #define lfrp_print_error print_to_file
    #define lfrp_print_info //print_to_file
#else // lfrp_log_to_file
    #define lfrp_print_error printf
    #ifdef _DEBUG
        #define lfrp_print_info  printf
    #else
        #define lfrp_print_info
    #endif // _DEBUG
#endif // lfrp_log_to_file

enum sequence_kind
{
    seq_client = 0,
    seq_server
};

enum packet_type
{
    packet_type_auth_server = 1,  // 服务登录
    packet_type_auth_visitor,      // 访问者登录
    packet_type_heartbeat,       // 心跳
    packet_type_data_begin = 100,   // 数据包类型开始，区间包格式:MaginNum,type,len,SocketID
    packet_type_data,             // 数据包
    packet_type_data_end = 999,   // 数据包类型结束，用于分段结束，也用于业务结束
    packet_type_tunnel_begin = 1000,   // 通道之间的消息，不涉及业务
    packet_type_tunnel_end = 1999,   // 通道之间的消息，不涉及业务；用于分段结束，也用于业务结束
    packet_type_unknown = 10000,
};

// 记录
enum record_type
{
    record_type_unknown = 0,     // 未知类型，不需要记录，比如lfrp_tunnel收到新建连接
    record_type_tun_recv = 1,   // lfrp_client和lfrp_server跟通道的接受
    record_type_tun_send,       // lfrp_client和lfrp_server跟通道的发送
    record_type_bus_recv,       // lfrp_client和lfrp_server跟非通道的接受
    record_type_bus_send,       // lfrp_client和lfrp_server跟非通道的发送
    record_type_stun_recv,      // lfrp_tunnel跟业务服务侧连接的接受
    record_type_stun_send,      // lfrp_tunnel跟业务服务侧连接的发送
    record_type_ctun_recv,      // lfrp_tunnel跟客户侧连接的接受
    record_type_ctun_send,      // lfrp_tunnel跟客户侧连接的发送
};


#ifdef _WIN32
#define lfrp_elem_buffer_size    1024*1024   // 增大内容避免不停new内存
#else
#define lfrp_elem_buffer_size    16*1024   // 增大内容避免不停new内存
#endif
#define lfrp_recv_buffer_size    10*1024        // socket接受一次大小
#define lfrp_buffer_size 1024
#define lfrp_pack_size_header 12
#define lfrp_pack_size_auth  16
#define lfrp_pack_size_data_beg  20
#define lfrp_pack_size_data  20
#define lfrp_pack_size_header_max 20

#ifdef _WIN32
#define lfrp_send_flags     0
#else
#define lfrp_send_flags     MSG_NOSIGNAL
#endif


struct packet_buffer
{
    packet_buffer()
        : byte_length(0), buffer_ptr(nullptr), created_at_seconds(0)
    {
    }

    int byte_length;
    char* buffer_ptr;
    uint64_t created_at_seconds;
};
typedef std::vector<packet_buffer> packet_buffers;

struct send_buffer : public packet_buffer
{
    send_buffer()
        : send_offset(0)
    {
    }

    int send_offset;
};
typedef std::vector<send_buffer> send_buffers;

class lfrp_socket
{
public:
    lfrp_socket();
    ~lfrp_socket();

    void init_member();
    void clear_buffer();

public:
    socket_handle sock;
    socket_event_mask event_flags;                   // 注意EPOLL复用了这个标志位做trans
    int packet_magic;
    int service_number;          // 服务提供编号，用于区分Business侧提供的服务，认证包带
    int socket_id;              // Select: Cli socketID; 业务客户端建立的SocketID，packet_type_data_begin包带，通道Elem是临时存下
                                // Epoll: Cli Virtual Increamental ID，避免socket复用导致问题；用于链路传输Cli侧唯一标识（全链路是SN + VID唯一标识）

    int packet_sequence;               // 为每个SocketID连接

    // 接收数据相关
    int type_code;                  // 收到的包类型
    int packet_length;               // 包含头部8个字节
    // 接受数据buffer
    int buffered_length;
    char inline_buffer[lfrp_elem_buffer_size]; //前12个字节放MagicNum、Type和packet_length，可跟多个包
    char* buffer_ptr;            // 超过lfrp_buffer_size只用这个存
    int buffer_capacity;              // 分配的buffer_ptr大小

    //发送队列
    send_buffers send_queue;      // lfrp_tunnel里存AES加密数据，避免重复加解密；其他存原始数据

    unsigned int accepted_at_seconds;    // Accept的时间
    unsigned int last_receive_seconds;  // 最后一次接收数据的时间，有心跳包，防止假连

    uint64_t created_at_seconds;

#if 1//def lfrp_use_aes
    char inline_encrypted_buffer[lfrp_elem_buffer_size];
    char* encrypted_buffer_ptr;           // 收到的原始加密流
    int encrypted_buffered_length;
    int encrypted_buffer_capacity;
#endif
};

class socket_pair
{
public:
    socket_pair()
        :server_side(nullptr), visitor_side(nullptr)
    {}
    lfrp_socket* server_side;
    lfrp_socket* visitor_side;
};
typedef std::map<int, socket_pair> socket_pair_map;       // lfrp_tunnel服务根据nServerNumber管理socket对
typedef socket_pair_map::iterator socket_pair_iterator;
typedef std::vector<lfrp_socket*> socket_vector;
typedef std::map<int, lfrp_socket*> socket_map;         // 业务端点根据soketID管理多连接
typedef std::map<int, int>  sequence_map;                    // socketID->NextSeq


void lfrp_set_fds(lfrp_socket* socket_state, fd_set& read_fd_set, fd_set& write_fd_set);
char* get_socket_buffer(lfrp_socket* socket_state);
char* get_socket_encrypted_buffer(lfrp_socket* socket_state);

// 解析包里的头信息
int parse_packet_header(lfrp_socket* socket_state);
int parse_packet_header(char* buffer_ptr, int buffered_length, int& type_code, int& packet_length);

// 添加result的data_ptr数据到Buffer
bool add_data_to_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* data_ptr, int result);

// 从Buffer里移packet_length的包数据到destination_buffer
bool remove_data_from_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* destination_buffer, int& packet_length);

// recv封装，用于加入aes以及内存管理
int lfrp_recv(lfrp_socket* socket_state, record_type type_code);                          // 数据流接收封装，返回值小于0错误，等于0断开，大于0正常
int lfrp_tunnel_aes_recv(lfrp_socket* socket_state, record_type type_code);
int add_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result);       // 通用获取数据，全解密
int add_tunnel_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result);    // 通道获取数据，只用解出包头

// 三个服务都是socket对，之间流转数据包
bool move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);
bool move_send_aes_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket);

// 取一个数据包
void fetch_one_packet(lfrp_socket* socket_state, char* destination_buffer);

// 丢弃一个数据包
void drop_one_packet(lfrp_socket* socket_state);

// 心跳包
void make_heartbeat_packet(packet_buffer& buf);

// User侧或Bussiness侧异常，组装通知另一侧断开的消息
void make_data_end_packet(packet_buffer& buf, int socket_id, int sequence);

// lfrp_tunnel服务根据一侧通道异常，组装通知Client或Server断开业务的消息
void make_tunnel_end_packet(packet_buffer& buf);

// 加密数据块
void encrypt_buffer(packet_buffer& buf);

// close socket封装，带上清理内存
void close_lfrp_socket(lfrp_socket* socket_state);

// Seq是User侧或Bussiness侧各自发起包带的，用于调试数据包在链路流转的问题
int get_next_sequence(sequence_kind type_code, int socket_id);
void remove_sequence_key(int socket_id);

// 获取buffer中的socket信息
void get_info_from_buffer(packet_buffer& buf, int& type_code, int& byte_length, int& socket_id, int& sequence);

// 获取最后一个包信息，注意这个函数要求最后的包头至少包含包大小字段
int get_last_packet_length_info(lfrp_socket* socket_state, int& buffered_length, int& packet_length);

// 初始化socket
int init_socket();

// 连接socket封装
int pre_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
int process_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
int connect_socket(socket_handle& connecting_socket, const char* ip_address, int port);
int check_connected(socket_handle& connecting_socket);

// 监听socket
int listen_socket(socket_handle& listening_socket, const char* ip_address, int port);

// 判断是否需要等一下再发送，比如缓冲区堵住
bool is_retryable_send_error(int error_code);

void delete_buffer_items(send_buffers& buffers, int index);

uint64_t get_current_milliseconds();
unsigned int get_current_seconds();
const char* get_current_time_string();    // 单线程使用，todo 多线程可能乱码但不至于崩溃
void init_log(const char* file);
void print_to_file(const char* format, ...);

void init_section(const char* section);
void record_socket_data(record_type type_code, int socket_number, char* data_ptr, int byte_length);

std::vector<std::string> split_string(const std::string& str, char delim);
std::vector<int> strings_to_integers(std::vector<std::string>& strings);

#endif // lfrp_global_h
