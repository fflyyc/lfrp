#include "client_config.h"
#include "core/logging.h"
#include "core/protocol/packet.h"
#include "io/socket_connect.h"

#include <cstdlib>
#include <cstring>
int main(int argc, char** argv)
{
    client_config config;
    lfrp_print_error("%s Usage: lfrp_client -h ListenAddress -th TunnelAddress -tp TunnelPort -sp ListenPort -sn ServiceNumber -k AESKey (default listener %s:%d)\n",
                     get_current_time_string(), config.server_host.c_str(), config.server_port);
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 && i + 1 < argc)
        {
            config.server_host = argv[++i];
        }
        else if (strcmp(argv[i], "-th") == 0 && i + 1 < argc)
        {
            i++;
            config.tunnel_host = argv[i];
        }
        else if (strcmp(argv[i], "-tp") == 0 && i + 1 < argc)
        {
            i++;
            config.tunnel_port = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-sp") == 0 && i + 1 < argc)
        {
            i++;
            config.server_port = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
        {
            i++;
            config.aes_key = argv[i];
        }
        else if (strcmp(argv[i], "-sn") == 0 && i + 1 < argc)
        {
            i++;
            config.service_number = atoi(argv[i]);
        }
        else if (strcmp(argv[i], "-snr") == 0 && i + 1 < argc)
        {
            config.service_ranges.push_back(argv[++i]);
        }
    }

    initialize_packet_encryption(config.aes_key.c_str());
    if (initialize_platform_sockets() != 0)
    {
        lfrp_print_socket_error("WSAStartup()");
        return 1;
    }
    init_section("lfrp_client");
    return run_client(config);
}
