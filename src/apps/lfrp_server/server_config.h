#pragma once

#include <string>

int default_business_port();
#include <vector>

struct server_config
{
    std::string server_host = "127.0.0.1";
    int server_port = default_business_port();
    std::string tunnel_host = "127.0.0.1";
    int tunnel_port = 6868;
    int service_number = 1;
    std::string aes_key = "asdf1234567890";
    std::vector<std::string> service_ranges;
};

int run_server(const server_config& config);
