#include "echo_server.h"

#include <cstdlib>
#include <cstring>

int main(int argc, char** argv)
{
    int port = 10001;
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
        {
            i++;
            port = atoi(argv[i]);
        }
    }

    run_echo_server(port);
    return 0;
}
