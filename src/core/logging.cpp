#include "core/logging.h"

#include <cstdarg>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>

// Call this function from a single thread because it uses static storage.
const char* get_current_time_string()
{
    // Get the current system time.
    time_t current_time = time(nullptr);

    // Convert the time to local time.
    tm* local_time = localtime(&current_time);

    // Format the time with std::strftime.
    static char time_string[100];
    strftime(time_string, sizeof(time_string), "%Y-%m-%d %H:%M:%S", local_time);

    return time_string;
}

static FILE* log_file = nullptr;
static std::mutex mtx_log_file;
void init_log(const char* file)
{
    log_file = fopen(file, "wa+");
}

void print_to_file(const char* format, ...)
{
    if (log_file)
    {
#define lfrp_log_buffer_size 10 * 1024
        char ay[lfrp_log_buffer_size] = { 0 };
        va_list va;
        va_start(va, format);
        vsnprintf(ay, lfrp_log_buffer_size, format, va);
        //vsprintf(ay, format, va);
        //vsprintf(format, va);
        va_end(va);
        int byte_length = strlen(ay);
        std::unique_lock<std::mutex> lock(mtx_log_file);
        fwrite(ay, sizeof(char), byte_length, log_file);
        fflush(log_file);
    }
}

static std::string record_section;
void init_section(const char* section)
{
    if (section)
    {
        record_section = section;
    }
}

//
void record_socket_data(record_type type_code, int socket_number, char* data_ptr, int byte_length)
{
#ifndef lfrp_record_socket_data
    return;
#endif

    std::string record_file_name = "./" + record_section;
    //record_file_name += type_code == 0 ? "_recv_" : "_send_";
    switch (type_code)
    {
    case record_type_tun_recv:
        record_file_name += "_tun_recv_";
        break;
    case record_type_tun_send:
        record_file_name += "_tun_send_";
        break;
    case record_type_bus_recv:
        record_file_name += "_bus_recv_";
        break;
    case record_type_bus_send:
        record_file_name += "_bus_send_";
        break;
    case record_type_stun_recv:
        record_file_name += "_server_tunnel_recv_";
        break;
    case record_type_stun_send:
        record_file_name += "_server_tunnel_send_";
        break;
    case record_type_ctun_recv:
        record_file_name += "_client_tunnel_recv_";
        break;
    case record_type_ctun_send:
        record_file_name += "_client_tunnel_send_";
        break;
    case record_type_unknown:
        return;
        break;
    default:
        break;
    }

    char buffer[256] = { 0 };
    sprintf(buffer, "%d", socket_number);
    record_file_name += buffer;
    FILE* log_file = fopen(record_file_name.c_str(), "a+");
    fwrite(data_ptr, sizeof(char), byte_length, log_file);
    fflush(log_file);
    fclose(log_file);
}
