#include "tunnel_config.h"
#include "core/logging.h"
#include "core/protocol/packet.h"
#include "io/socket_connect.h"

#include <cstdlib>
#include <cstring>
int main(int argc, char** argv)
{
    tunnel_config config;
    lfrp_print_error("%s Usage: lfrp_tunnel -h ListenAddress -p ListenPort -k AESKey (default listener %s:%d)\n",
                     get_current_time_string(), config.tunnel_bind_host.c_str(), config.port);
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 && i + 1 < argc)
        {
            i++;
            config.tunnel_bind_host = argv[i];
        }
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
        {
            i++;
            config.port = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
        {
            i++;
            config.aes_key = argv[i];
        }
    }

    initialize_packet_encryption(config.aes_key.c_str());
    if (initialize_platform_sockets() != 0)
    {
        lfrp_print_socket_error("WSAStartup()");
        return 1;
    }
    init_section("lfrp_tunnel");
    return run_tunnel(config);
}
