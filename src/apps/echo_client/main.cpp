#include "echo_client.h"

#include <cstdlib>
#include <cstring>

int main(int argc, char* argv[])
{
    std::string ip = "127.0.0.1";
    int port = 12345;
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 && i + 1 < argc)
        {
            i++;
            ip = argv[i];
        }
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
        {
            i++;
            port = atoi(argv[i]);
        }
    }

    run_echo_client(ip, port);
    return 0;
}
