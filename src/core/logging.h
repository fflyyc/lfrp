#pragma once

#include <cstdio>

//#define lfrp_record_socket_data  // Enable logging of data sent and received on sockets.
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
    record_type_unknown = 0,     // Unknown type. Skip logging, for example when lfrp_tunnel accepts a new connection.
    record_type_tun_recv = 1,   // Data received from the tunnel by lfrp_client or lfrp_server.
    record_type_tun_send,       // Data sent to the tunnel by lfrp_client or lfrp_server.
    record_type_bus_recv,       // Data received outside the tunnel by lfrp_client or lfrp_server.
    record_type_bus_send,       // Data sent outside the tunnel by lfrp_client or lfrp_server.
    record_type_stun_recv,      // Data received by lfrp_tunnel from the service-side connection.
    record_type_stun_send,      // Data sent by lfrp_tunnel to the service-side connection.
    record_type_ctun_recv,      // Data received by lfrp_tunnel from the visitor-side connection.
    record_type_ctun_send,      // Data sent by lfrp_tunnel to the visitor-side connection.
};


const char* get_current_time_string();    // Use from a single thread. TODO: Concurrent calls can garble the output.
void init_log(const char* file);
void print_to_file(const char* format, ...);
void init_section(const char* section);
void record_socket_data(record_type type_code, int socket_number, char* data_ptr, int byte_length);
