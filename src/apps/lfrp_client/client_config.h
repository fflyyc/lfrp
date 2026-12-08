#pragma once

#include <string>
#include <vector>

struct client_config
{
    std::string server_host = "127.0.0.1";
    int server_port = 12345;
    std::string tunnel_host = "127.0.0.1";
    int tunnel_port = 6868;
    int service_number = 1;
    std::string aes_key = "asdf1234567890";
    std::vector<std::string> service_ranges;
};

int run_client(const client_config& config);
