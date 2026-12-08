#pragma once

#include "core/packet_buffer.h"
#include "platform/socket_ops.h"

#include <map>

constexpr socket_event_mask lfrp_op_read = 0x10;
constexpr socket_event_mask lfrp_op_write = 0x20;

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

    char inline_encrypted_buffer[lfrp_elem_buffer_size];
    char* encrypted_buffer_ptr;           // 收到的原始加密流
    int encrypted_buffered_length;
    int encrypted_buffer_capacity;
};

typedef std::vector<lfrp_socket*> socket_vector;
typedef std::map<int, lfrp_socket*> socket_map;         // 业务端点根据soketID管理多连接

void close_lfrp_socket(lfrp_socket* socket_state);
