#pragma once

#include <string>

struct tunnel_config
{
    std::string tunnel_bind_host = "127.0.0.1";
    int port = 6868;
    std::string aes_key = "asdf1234567890";
};

int run_tunnel(const tunnel_config& config);
