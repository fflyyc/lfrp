#include "echo_server.h"
#include "platform/socket_ops.h"
#include "io/select/select_native.h"
#include <algorithm>

#include <cstdlib>
#include <cstring>
#include <iostream>

namespace
{
#define lfrp_ip "127.0.0.1"
#define lfrp_default_port 10001
#define lfrp_print_socket_error(e) fprintf(stderr,"\n[Server]%s 执行失败: %d\n",e,get_last_socket_error())
#ifndef lfrp_default_backlog
#define lfrp_default_backlog 128     // backlog太小会导致队列满而使得一些请求被丢弃
#endif
#define lfrp_max_io_pend 10

int curr_size = 0; //当前的句柄数
#define lfrp_op_read 0x10
#define lfrp_op_write 0x20//定义结构体用于储存通信信息

#define lfrp_max_send_size   512
#define lfrp_buffer_size     lfrp_max_send_size+1


typedef struct echo_socket_entry_tag
{
    socket_handle sock;
    socket_event_mask event_flags;
    char name[100];
    char inline_buffer[lfrp_buffer_size];
    int  buffer_length;
} echo_socket_entry;

int main_select(int port)
{
    struct sockaddr_in client_service;
    socket_handle listening_socket = invalid_socket;
    int result = 0;
    if (initialize_platform_sockets() != 0)
    {
        lfrp_print_socket_error("WSAStartup()");
        return 1;
    }

    client_service.sin_family = AF_INET;
    //client_service.sin_addr.s_addr = inet_addr(IP);
    client_service.sin_addr.s_addr = htonl(INADDR_ANY);
    client_service.sin_port = htons(port);
    if (invalid_socket ==
        (listening_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP))
        )
    {
        lfrp_print_socket_error("socket()");
        return 1;
    }
    set_listener_nonblocking(listening_socket);
    if (socket_error == bind(listening_socket,
        (sockaddr*)&client_service,
        sizeof(client_service)
    ))
    {
        lfrp_print_socket_error("bind()");
        close_native_socket(listening_socket);
        return 1;
    }
    if (socket_error == listen(listening_socket, lfrp_default_backlog))
    {
        lfrp_print_socket_error("listen()");
        close_native_socket(listening_socket);
    }
    printf("[Server]监听 %s:%d\n", lfrp_ip, port);    //存放所有的socket，包括用于accept的socket。
    echo_socket_entry sock_list[10];
    echo_socket_entry client_socket_value[10];  // 访问服务的client
    //将监听socket设为socklist第一个元素
    curr_size = 0;    // 一个大循环，不断的接收客户端请求
    while (true)
    {
        //循环判断是否有请求需要处理
        fd_set read_fd_set, write_fd_set;
        while (true)
        {
            FD_ZERO(&read_fd_set);
            FD_ZERO(&write_fd_set);
            FD_SET(listening_socket, &read_fd_set);
            socket_handle max_socket = listening_socket;
            for (int i = 0; i < curr_size; i++)
            {
                //对需要send的客户端连接select
                if (sock_list[i].event_flags == lfrp_op_write)
                {
                    FD_SET(sock_list[i].sock, &write_fd_set);
                }
                //对所有的客户端连接select
                FD_SET(sock_list[i].sock, &read_fd_set);
                max_socket = std::max<socket_handle>(max_socket, sock_list[i].sock);
            }
            //这个操作会被阻塞
            result = wait_select(max_socket, &read_fd_set, &write_fd_set, NULL, NULL);
            if (FD_ISSET(listening_socket, &read_fd_set))
            {
                socket_handle new_client_socket = accept(listening_socket, NULL, NULL);
                sock_list[curr_size].sock = new_client_socket;
                sock_list[curr_size++].event_flags = lfrp_op_read;
                printf("[Server]accept sockeID:%d\n", new_client_socket);
                break;
            }
            //其他socket可用了，判断哪些能读，哪些能写
            if (should_process_select_set(read_fd_set))
            {
                for (int i = 0; i < curr_size; i++)
                {
                    if (FD_ISSET(sock_list[i].sock, &read_fd_set))
                    {
                        //开始recv
                        result = recv(sock_list[i].sock, sock_list[i].inline_buffer, lfrp_max_send_size, 0);
                        if (result == socket_error || result == 0)
                        {
                            close_native_socket(sock_list[i].sock);
                            //移除sock_list
                            for (int j = i; j < curr_size - 1; j++)
                            {
                                sock_list[i].sock = sock_list[i + 1].sock;
                            }
                            curr_size--;
                        }
                        else
                        {
                            sock_list[i].inline_buffer[result] = '\0';
                            sock_list[i].buffer_length = result;
                            sock_list[i].event_flags = lfrp_op_write;
                            printf("[Server]接收到:%s\n", sock_list[i].inline_buffer);
                        }
                    }
                }
            }
            if (should_process_select_set(write_fd_set))
            {
                for (int i = 0; i < curr_size; i++)
                {
                    if (FD_ISSET(sock_list[i].sock, &write_fd_set))
                    {
                        if (sock_list[i].event_flags == lfrp_op_write)
                        {
                            //开始send
                            result = send(sock_list[i].sock, sock_list[i].inline_buffer, sock_list[i].buffer_length, lfrp_send_flags);
                            //事实上，这里可能会有result小于buffer_length的情况
                            if (result == socket_error)
                            {
                                close_native_socket(sock_list[i].sock);
                                //移除sock_list
                                for (int j = i; j < curr_size - 1; j++)
                                {
                                    sock_list[i].sock = sock_list[i + 1].sock;
                                }
                                curr_size--;
                            }
                            else
                            {
                                sock_list[i].event_flags = lfrp_op_read;
                                printf("[Server]已发送:%d\n", result);
                            }
                        }
                    }
                }
            }
        }
    }
}
} // namespace

int run_echo_server(int port)
{
    return main_select(port);
}
