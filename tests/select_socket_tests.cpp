#include "io/select/select_loop.h"
#include "io/socket_connect.h"

#include <iostream>

namespace
{
// Keep the port reserved by a socket without listen(). A connection to that port
// is refused, and another test process cannot take it while the check runs.
bool test_refused_connection()
{
    const socket_handle reserved = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (reserved == invalid_socket)
        return false;

    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socket_option_length length = sizeof(endpoint);
    if (bind(reserved, reinterpret_cast<sockaddr*>(&endpoint), length) != 0 ||
        getsockname(reserved, reinterpret_cast<sockaddr*>(&endpoint), &length) != 0)
    {
        close_native_socket(reserved);
        return false;
    }

    socket_handle connection = invalid_socket;
    const int result = connect_socket(connection, "127.0.0.1", ntohs(endpoint.sin_port));
    close_native_socket(reserved);
    if (connection != invalid_socket)
    {
        close_native_socket(connection);
        return false;
    }
    return result < 0;
}

bool test_listener(const char* address, unsigned long expected_address)
{
    socket_handle listener = invalid_socket;
    if (listen_socket(listener, address, 0) != 0)
        return false;

    // A loopback connect also works against a wildcard listener. Inspect the
    // bound address to distinguish the two and get the kernel-assigned port.
    sockaddr_in endpoint{};
    socket_option_length length = sizeof(endpoint);
    const bool correct_address = getsockname(listener, reinterpret_cast<sockaddr*>(&endpoint), &length) == 0 &&
                                 ntohl(endpoint.sin_addr.s_addr) == expected_address;
    socket_handle connection = invalid_socket;
    const bool connected = correct_address &&
                           connect_socket(connection, "127.0.0.1", ntohs(endpoint.sin_port)) == 0;
    if (connection != invalid_socket)
        close_native_socket(connection);
    close_native_socket(listener);
    return connected;
}
} // namespace

int main()
{
    if (initialize_platform_sockets() != 0)
        return 1;

    const bool refused = test_refused_connection();
    const bool loopback = test_listener("127.0.0.1", INADDR_LOOPBACK);
    const bool wildcard = test_listener("0.0.0.0", INADDR_ANY);
    cleanup_platform_sockets();

    if (!refused || !loopback || !wildcard)
    {
        std::cerr << "Socket tests: refused=" << refused << ", loopback=" << loopback
                  << ", wildcard=" << wildcard << '\n';
        return 1;
    }
    std::cout << "PASS select connect completion and listener IPv4 binding\n";
    return 0;
}
