#include "io/select/select_loop.h"
#include "core/logging.h"
#include "io/sequence_state.h"
#include "io/socket_connect.h"

void lfrp_set_fds(lfrp_socket* socket_state, fd_set& read_fd_set, fd_set& write_fd_set)
{
    if (socket_state != nullptr)
    {
        // Watch client sockets with pending data for write readiness.
        if (socket_state->event_flags == lfrp_op_write)
        {
            FD_SET(socket_state->sock, &write_fd_set);
        }
        // Watch all client sockets for read readiness.
        FD_SET(socket_state->sock, &read_fd_set);
    }
}

namespace
{
int check_connected(socket_handle& connecting_socket)
{
    int operation_result = set_socket_blocking(connecting_socket, true);
    if (operation_result != socket_no_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d ioctlsocket error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, operation_result);
    }

    timeval timeval = { 0 };
    timeval.tv_sec = 0;
    timeval.tv_usec = 3 * 1000 * 1000;

    fd_set write_fds, error_fds;
    FD_ZERO(&write_fds);
    FD_ZERO(&error_fds);
    FD_SET(connecting_socket, &write_fds);
    FD_SET(connecting_socket, &error_fds);

    wait_select(connecting_socket, NULL, &write_fds, &error_fds, &timeval);
    if (FD_ISSET(connecting_socket, &write_fds))
    {
        return 0;
    }
    else
    {
        close_native_socket(connecting_socket);
        connecting_socket = invalid_socket;
        return -3;
    }
}
} // namespace

int connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    const int setup = pre_connect_socket(connecting_socket, ip_address, port);
    if (setup < 0)
    {
        return setup;
    }

    process_connect_socket(connecting_socket, ip_address, port);
    return check_connected(connecting_socket);
}

void close_lfrp_socket(lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
        return;
    lfrp_print_info("%s %s,%d: close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);

    if (socket_state->sock != invalid_socket)
    {
        remove_sequence_key(socket_state->sock);
        close_native_socket(socket_state->sock);
    }

    socket_state->clear_buffer();
    socket_state->sock = invalid_socket;
}

bool flush_select_send_queue(lfrp_socket& socket_state, int header_size)
{
    for (send_buffer& buffer : socket_state.send_queue)
    {
        int offset = header_size;
        while (offset < buffer.byte_length)
        {
            int sent = send(socket_state.sock, buffer.buffer_ptr + offset,
                buffer.byte_length - offset, lfrp_send_flags);
            if (sent > 0)
            {
                offset += sent;
                continue;
            }

            int error_code = sent == socket_error ? get_last_socket_error() : 0;
            if (sent != socket_error || !is_retryable_send_error(error_code))
            {
                lfrp_print_error("%s %s: socket %llu send returned %d, error %d\n",
                    get_current_time_string(), __FUNCTION__,
                    static_cast<unsigned long long>(socket_state.sock), sent, error_code);
                return false;
            }
            lfrp_sleep(1);
        }
        delete[] buffer.buffer_ptr;
        buffer.buffer_ptr = nullptr;
    }

    socket_state.send_queue.clear();
    socket_state.event_flags = lfrp_op_read;
    return true;
}
