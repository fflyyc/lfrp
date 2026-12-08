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
#define lfrp_default_backlog 128     // A small backlog can fill up and drop incoming connection requests.
#endif
#define lfrp_max_io_pend 10

int curr_size = 0; // Number of active descriptors.
#define lfrp_op_read 0x10
#define lfrp_op_write 0x20// Operation code for write readiness.

#define lfrp_max_send_size   512
#define lfrp_buffer_size     lfrp_max_send_size+1


typedef struct echo_socket_entry_tag
{
    // Each echo connection keeps its own pending reply between the read and the
    // write dispatch, which can run on different iterations of the event loop.
    socket_handle sock;
    socket_event_mask event_flags;
    char inline_buffer[lfrp_buffer_size];
    int  buffer_length;
    int send_offset;
} echo_socket_entry;

int main_select(int port)
{
    // This program speaks plain TCP and can serve as the upstream for lfrp_server.
    // Its event loop shows how a read on an accepted socket becomes a queued reply.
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
        return 1;
    }
    printf("[Server]监听 %s:%d\n", lfrp_ip, port);    // Track all sockets, including the listener used by accept.
    echo_socket_entry sock_list[lfrp_max_io_pend]{};
    curr_size = 0;    // Start with no connected clients before entering the loop.
    while (true)
    {
        // Poll for events to process.
        fd_set read_fd_set, write_fd_set;
        while (true)
        {
            FD_ZERO(&read_fd_set);
            FD_ZERO(&write_fd_set);
            FD_SET(listening_socket, &read_fd_set);
            socket_handle max_socket = listening_socket;
            for (int i = 0; i < curr_size; i++)
            {
                // Watch client sockets with pending data for write readiness.
                if (sock_list[i].event_flags == lfrp_op_write)
                {
                    FD_SET(sock_list[i].sock, &write_fd_set);
                }
                else
                {
                    // Drain the current reply before a new read can overwrite its buffer.
                    FD_SET(sock_list[i].sock, &read_fd_set);
                }
                max_socket = std::max<socket_handle>(max_socket, sock_list[i].sock);
            }
            // Wait for socket readiness. This call can block.
            result = wait_select(max_socket, &read_fd_set, &write_fd_set, NULL, NULL);
            if (result <= 0)
                continue;
            if (FD_ISSET(listening_socket, &read_fd_set))
            {
                socket_handle new_client_socket = accept(listening_socket, NULL, NULL);
                if (new_client_socket != invalid_socket)
                {
                    if (curr_size == lfrp_max_io_pend || !select_supports_socket(new_client_socket))
                        close_native_socket(new_client_socket);
                    else
                    {
                        sock_list[curr_size].sock = new_client_socket;
                        sock_list[curr_size++].event_flags = lfrp_op_read;
                        printf("[Server] accepted socket %llu\n", static_cast<unsigned long long>(new_client_socket));
                    }
                }
            }
            // Check which sockets are ready for reading or writing.
            if (should_process_select_set(read_fd_set))
            {
                for (int i = 0; i < curr_size; i++)
                {
                    if (FD_ISSET(sock_list[i].sock, &read_fd_set))
                    {
                        // Read from the socket.
                        result = recv(sock_list[i].sock, sock_list[i].inline_buffer, lfrp_max_send_size, 0);
                        if (result == socket_error || result == 0)
                        {
                            close_native_socket(sock_list[i].sock);
                            // Move the complete slot so the replacement keeps its own pending reply.
                            sock_list[i] = sock_list[curr_size - 1];
                            --curr_size;
                            --i;
                        }
                        else
                        {
                            sock_list[i].inline_buffer[result] = '\0';
                            sock_list[i].buffer_length = result;
                            sock_list[i].send_offset = 0;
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
                            // Keep the unsent suffix for the next write-ready event.
                            echo_socket_entry& entry = sock_list[i];
                            result = send(entry.sock, entry.inline_buffer + entry.send_offset,
                                          entry.buffer_length - entry.send_offset, lfrp_send_flags);
                            if (result <= 0)
                            {
                                close_native_socket(entry.sock);
                                sock_list[i] = sock_list[curr_size - 1];
                                --curr_size;
                                --i;
                            }
                            else
                            {
                                entry.send_offset += result;
                                if (entry.send_offset == entry.buffer_length)
                                    entry.event_flags = lfrp_op_read;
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
