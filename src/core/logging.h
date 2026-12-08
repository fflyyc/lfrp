#pragma once

#include <cstdio>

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


const char* get_current_time_string();    // 单线程使用，todo 多线程可能乱码但不至于崩溃
void init_log(const char* file);
void print_to_file(const char* format, ...);
void init_section(const char* section);
void record_socket_data(record_type type_code, int socket_number, char* data_ptr, int byte_length);
