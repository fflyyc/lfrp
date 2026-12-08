#include "echo_client.h"
#include "platform/socket_ops.h"

#include <cstdlib>
#include <cstring>
#include <iostream>

namespace
{
socket_handle client_socket = invalid_socket;
constexpr int lfrp_max_send_size = 512;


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
        cleanup_platform_sockets();
        return -1;
    }
    set_socket_timeout(client_socket, SO_SNDTIMEO);
    set_socket_timeout(client_socket, SO_RCVTIMEO);
    // Connect to the server over TCP.
    if (connect(client_socket, (struct sockaddr*)&ser, sizeof(ser)) == socket_error)
    {
        printf("connect() Failed: %d\n", get_last_socket_error());
        close_native_socket(client_socket);
        cleanup_platform_sockets();
        return -1;
    }
    printf("connect ok\n");

    return 0;
}

bool tcp_client_send(const char* data, int length)
{
    int offset = 0;
    while (offset < length)
    {
        const int sent = send(client_socket, data + offset, length - offset, lfrp_send_flags);
        if (sent <= 0)
        {
            printf("send Failed: %d\n", get_last_socket_error());
            return false;
        }
        offset += sent;
    }
    return true;
}

bool tcp_client_recv(char* data, int length)
{
    // The echo fixture knows the expected size because it generated the request.
    // Read that many TCP bytes, since a response can span several recv calls.
    int offset = 0;
    while (offset < length)
    {
        const int received = recv(client_socket, data + offset, length - offset, 0);
        if (received <= 0)
        {
            if (received == socket_error)
                printf("recv() Failed: %d\n", get_last_socket_error());
            else
                printf("Connection closed before the echo was complete\n");
            return false;
        }
        offset += received;
    }
    return true;
}

int close_tcp_client()
{
    close_native_socket(client_socket);
    cleanup_platform_sockets();

    return 0;
}


int tcp_client_test(const std::string& ip, int port)
{
    // The same echo test can target the upstream directly or the lfrp_client
    // listener. Through the proxy, each response has crossed all three LFRP roles.
    if (tcp_client_init(ip.c_str(), port) != 0)
        return 1;
    int count = 10;
    srand((unsigned int)time(0));
    while (count > 0)
    {
        std::string str = "test";
        const int message_size = rand() % (lfrp_max_send_size - static_cast<int>(str.size()) + 1);
        for (int i = 0; i < message_size; i++)
        {
            char c = (i % 26) + 'a';
            str += c;
        }

        printf("send:%s\n", str.c_str());
        std::string reply(str.size(), '\0');
        const int length = static_cast<int>(str.size());
        if (!tcp_client_send(str.data(), length) || !tcp_client_recv(&reply[0], length) || reply != str)
        {
            close_tcp_client();
            return 1;
        }
        printf("rcv:%s\n", reply.c_str());

        lfrp_sleep(1);
        count--;
    }
    close_tcp_client();
    return 0;
}
} // namespace

int run_echo_client(const std::string& ip, int port)
{
    return tcp_client_test(ip, port);
}
