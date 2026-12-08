#include "io/select/select_loop.h"
#include "core/logging.h"
#include "io/sequence_state.h"
#include "io/socket_connect.h"

void lfrp_set_fds(lfrp_socket* socket_state, fd_set& read_fd_set, fd_set& write_fd_set)
{
    // Watching every connected socket for writes would keep select waking up even
    // with empty queues, since an idle TCP socket is normally writable.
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
bool wait_for_connection(socket_handle connecting_socket)
{
    timeval timeout = {3, 0};
    fd_set write_fds, error_fds;
    FD_ZERO(&write_fds);
    FD_ZERO(&error_fds);
    FD_SET(connecting_socket, &write_fds);
    FD_SET(connecting_socket, &error_fds);

    if (wait_select(connecting_socket, nullptr, &write_fds, &error_fds, &timeout) <= 0)
        return false;

    // Readiness means connect completed, including refusals. SO_ERROR gives the
    // result on both platforms, even when Linux reports a failed socket writable.
    int connect_error = 0;
    socket_option_length length = sizeof(connect_error);
    return getsockopt(connecting_socket, SOL_SOCKET, SO_ERROR,
                      reinterpret_cast<char*>(&connect_error), &length) == 0 && connect_error == 0;
}
} // namespace

int connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    const int setup = pre_connect_socket(connecting_socket, ip_address, port);
    if (setup < 0)
    {
        return setup;
    }

    if (!select_supports_socket(connecting_socket))
    {
        close_native_socket(connecting_socket);
        connecting_socket = invalid_socket;
        return -3;
    }

    const int result = process_connect_socket(connecting_socket, ip_address, port);
    const bool connected = result == 0 || (is_connect_pending_error(get_last_socket_error()) &&
                                          wait_for_connection(connecting_socket));
    // The select send path expects blocking sends with the socket timeouts from setup.
    if (connected && set_socket_blocking(connecting_socket, true) == socket_no_error)
        return 0;

    close_native_socket(connecting_socket);
    connecting_socket = invalid_socket;
    return -3;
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
    // Select keeps the current offset in this call while sending each buffer.
    // The header skip turns a decoded LFRP data frame back into ordinary TCP bytes.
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
