#include "echo_client.h"
#include "platform/socket_ops.h"

#include <cstdlib>
#include <cstring>
#include <iostream>

namespace
{
static socket_handle client_socket;
#define lfrp_client_count 1
static socket_handle echo_server_socket, echo_server_client_sockets[lfrp_client_count];
struct sockaddr_in echo_server_client_addresses[lfrp_client_count];

#define lfrp_max_send_size   512
#define lfrp_buffer_size     lfrp_max_send_size+1

#define lfrp_user_error -1


int tcp_client_init(const char* ip, int remote_port)
{
    struct sockaddr_in ser; // Server address.
    if (initialize_platform_sockets() != 0)
    {
        printf("Failed to load Winsock.\n");
        return -1;
    }
    ser.sin_family = AF_INET;                        // Initialize the server address.
    ser.sin_port = htons(remote_port);                     // Convert the port to network byte order.
    ser.sin_addr.s_addr = inet_addr(ip); // Convert the IP address to network byte order.
    client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);       // Create the TCP client socket.
    if (client_socket == invalid_socket)
    {
        printf("socket() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    // Connect to the server over TCP.
    if (connect(client_socket, (struct sockaddr*)&ser, sizeof(ser)) == invalid_socket)
    {
        printf("connect() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    printf("connect ok\n");

    return 0;
}

int tcp_client_send(unsigned char* message_buffer, int len)
{
    int result = send(client_socket, (const char*)message_buffer, len, lfrp_send_flags);
    if (result <= 0)
    {
        printf("send Failed: %d\n", get_last_socket_error());
    }
    return 0;
}

int tcp_client_recv(unsigned char* message_buffer, int* len)
{
    int result_length; // Number of bytes received from the server.

    result_length = recv(client_socket, (char*)message_buffer, lfrp_max_send_size, 0); // Receive data from the server.
    if (result_length == 0)
        return -1;
    else if (result_length == socket_error)
    {
        printf("recv() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    //else
    //        printf("recv() data from server: %s\n", message_buffer); // Print received data.
    *len = result_length;

    return result_length;
}

int close_tcp_client()
{
    close_native_socket(client_socket);
    cleanup_platform_sockets();

    return 0;
}


int tcp_client_test(const std::string& ip, int port)
{
    unsigned char message_buffer[lfrp_buffer_size] = { 0 };
    int received_length;

    tcp_client_init(ip.c_str(), port);
    int count = 10;
    srand((unsigned int)time(0));
    while (count > 0)
    {
        std::string str = "test";
        int message_size = rand() % lfrp_max_send_size;
        for (size_t i = 0; i < message_size; i++)
        {
            //char c = (rand() % 26) + 'a';
            char c = (i % 26) + 'a';
            str += c;
        }

        printf("send:%s\n", str.c_str());
        tcp_client_send((unsigned char*)str.c_str(), str.length());
        memset(message_buffer, 0, lfrp_buffer_size);
        received_length = tcp_client_recv(message_buffer, &received_length);
        if (received_length > 0)
        {
            if (str.compare((char*)message_buffer) != 0)
            {
                printf("find error\n\n");
            }
            printf("rcv:%s\n", message_buffer);
        }


        lfrp_sleep(1);
        count--;
    }
    return 0;
}
} // namespace

int run_echo_client(const std::string& ip, int port)
{
    return tcp_client_test(ip, port);
}
