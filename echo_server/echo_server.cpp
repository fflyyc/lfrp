// echo_server.cpp : 此文件包含 "main" 函数。程序执行将在此处开始并结束。
//

#include <stdlib.h>
#include <stdio.h>
#include <iostream>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>

using socket_handle = SOCKET;
using socket_event_mask = DWORD;
constexpr socket_handle invalid_socket = INVALID_SOCKET;
constexpr int socket_error = SOCKET_ERROR;
inline int get_last_socket_error() { return WSAGetLastError(); }
#pragma comment(lib,"ws2_32.lib")
#define lfrp_close_socket closesocket
#elif 1/*defined(lfrp_use_epoll)*/
#include "../global.h"
#include "../global_epoll.h"
#undef lfrp_buffer_size
#define lfrp_close_socket close
#else
#include <sys/types.h>      
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

using socket_handle = int;
using socket_event_mask = unsigned int;
constexpr int socket_error = -1;
constexpr socket_handle invalid_socket = static_cast<socket_handle>(-1);

static int get_last_socket_error() { return errno; }
#define lfrp_close_socket close
#define max(a,b)            (((a) > (b)) ? (a) : (b))
#endif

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

#ifdef _WIN32
#define lfrp_send_flags     0
#else
#define lfrp_send_flags     MSG_NOSIGNAL
#endif

int port = lfrp_default_port;
typedef struct echo_socket_entry_tag
{
    socket_handle sock;
    socket_event_mask event_flags;
    char name[100];
    char inline_buffer[lfrp_buffer_size];
    int  buffer_length;
} echo_socket_entry;

int main_select()
{
    int startup_result = 0;
    struct sockaddr_in client_service;
    socket_handle listening_socket = invalid_socket;
    int result = 0;
#ifdef _WIN32
    WSADATA wsa_data;
    if (0 != (startup_result = WSAStartup(MAKEWORD(2, 2), &wsa_data)))
    {
        WSASetLastError(startup_result); //WSAStartup不会自动设置错误代码
        lfrp_print_socket_error("WSAStartup()");
        return 1;
    }
#endif //  _WIN32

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
#ifdef _WIN32
    u_long type = 1;
    ioctlsocket(listening_socket, FIONBIO, &type);
#else
    fcntl(listening_socket, F_SETFL, O_NONBLOCK);
#endif
    if (socket_error == bind(listening_socket,
        (sockaddr*)&client_service,
        sizeof(client_service)
    ))
    {
        lfrp_print_socket_error("bind()");
        lfrp_close_socket(listening_socket);
        return 1;
    }
    if (socket_error == listen(listening_socket, lfrp_default_backlog))
    {
        lfrp_print_socket_error("listen()");
        lfrp_close_socket(listening_socket);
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
                max_socket = max(max_socket, sock_list[i].sock);
            }
            //这个操作会被阻塞
#ifdef _WIN32
            result = select(0, &read_fd_set, &write_fd_set, NULL, NULL);
#else
            result = select(max_socket + 1, &read_fd_set, &write_fd_set, NULL, NULL);
#endif
            if (FD_ISSET(listening_socket, &read_fd_set))
            {
                socket_handle new_client_socket = accept(listening_socket, NULL, NULL);
                sock_list[curr_size].sock = new_client_socket;
                sock_list[curr_size++].event_flags = lfrp_op_read;
                printf("[Server]accept sockeID:%d\n", new_client_socket);
                break;
            }
            //其他socket可用了，判断哪些能读，哪些能写
#ifdef _WIN32
            if (read_fd_set.fd_count > 0)
#endif
            {
                for (int i = 0; i < curr_size; i++)
                {
                    if (FD_ISSET(sock_list[i].sock, &read_fd_set))
                    {
                        //开始recv
                        result = recv(sock_list[i].sock, sock_list[i].inline_buffer, lfrp_max_send_size, 0);
                        if (result == socket_error || result == 0)
                        {
                            lfrp_close_socket(sock_list[i].sock);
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
#ifdef _WIN32
            if (write_fd_set.fd_count > 0)
#endif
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
                                lfrp_close_socket(sock_list[i].sock);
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

#ifdef lfrp_use_epoll
typedef std::map<int, packet_buffers> socket_data_map;
socket_data_map* socket_data_maps = nullptr;

int echo_server_read(int index, int sock, char* buffer_ptr, int count)
{
    // Accept后同时可读写，也可以通过socket_data_maps转来模拟业务异步
    packet_buffer buf;
    buf.buffer_ptr = new char[count];
    memcpy(buf.buffer_ptr, buffer_ptr, count);
    buf.byte_length = count;
    
    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        packet_buffers& buffers = iter->second;
        buffers.push_back(buf);
        lfrp_print_info("%s %s,%d: echo_server_read socketID %d recv more than one data first size %d and cur size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, buffers[0].byte_length, count);
    }
    else
    {
        packet_buffers buffers;
        buffers.push_back(buf);
        socket_data_maps[index].insert(std::make_pair(sock, buffers));
    }
    fire_write_event(sock);

    return 0;

    int send_offset = 0;
    int result = send(sock, buffer_ptr + send_offset, count - send_offset, lfrp_send_flags);
    while ((result > 0 && result < count - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
    {
        if (result > 0 && result < count - send_offset)
        {
            send_offset += result;
        }
        else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
        { // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
            lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, count);
            lfrp_sleep(1);
        }
        result = send(sock, buffer_ptr + send_offset, count - send_offset, lfrp_send_flags);
    }
    if (result == socket_error || result == 0)
    {
        lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
    }

    return 0;
}
int echo_server_write(int index, int sock)
{
    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        packet_buffers& buffers = iter->second;
        for (int i = 0; i < buffers.size(); i++)
        {
            packet_buffer& buf = buffers[i];
            int send_offset = 0;
            int result = send(sock, buf.buffer_ptr + send_offset, buf.byte_length - send_offset, lfrp_send_flags);
            while ((result > 0 && result < buf.byte_length - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
            {
                if (result > 0 && result < buf.byte_length - send_offset)
                {
                    send_offset += result;
                }
                else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
                { // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
                    lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr WSAEWOULDBLOCK\n", get_current_time_string(), __FUNCTION__, __LINE__, buf.byte_length);
                    lfrp_sleep(1);
                }
                result = send(sock, buf.buffer_ptr + send_offset, buf.byte_length - send_offset, lfrp_send_flags);
            }
            if (result == socket_error || result == 0)
            {
                lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
            }
            delete[] buf.buffer_ptr;
        }
        buffers.clear();
        socket_data_maps[index].erase(iter);
    }
    
    return 0;
}
int echo_server_close(int index, int sock)
{
    //close(sock);
    close_socket_instance(index, sock);

    return 0;
}

int echo_server_timer()
{
    lfrp_print_info("%s %s,%d: echo_server_timer\n", get_current_time_string(), __FUNCTION__, __LINE__);
    common_timer();
    return 0;

}
int main_echo_epoll()
{
    // 初始化socket
    init_socket();

    init_log("./echo_server.txt");

    // 初始化epooll工作线程相关
    set_bus_worker_callbacks(echo_server_read, echo_server_write, echo_server_close, nullptr, nullptr, echo_server_timer);
    init_worker_threads();
    socket_data_maps = new socket_data_map[thread_count];

    // 监听端口
    socket_handle listening_socket = invalid_socket;
    int result = epoll_listen_socket(epoll_fd, listening_socket, lfrp_ip, port);
    if (result != 0)
    {
        return 1;
    };
    
    main_epoll(epoll_fd, listening_socket);
    exit_requested = true;

    return 0;
}
#endif

int main(int argc, char** argv)
{
    int i = 0;
    for (i = 0; i < argc; i++)
    {
        if (strcmp(argv[i], "-p") == 0 && i + 1 <= argc)
        {
            i++;
            port = atoi(argv[i]);
        }
    }
    
#ifdef lfrp_use_epoll
    main_echo_epoll();
#else
    main_select();
#endif
}