#include "io/packet_stream.h"

#include <cstring>

namespace
{
// The length identifies which array holds the full stream. Crossing the inline
// limit copies the existing bytes to the heap so callers still see one contiguous range.
bool add_data_to_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* data_ptr, int result)
{
    // Copy the incoming data.
    if (buffered_length + result <= lfrp_elem_buffer_size)
    { // Use only the inline buffer.
        memcpy(&(inline_buffer[buffered_length]), data_ptr, result);
        buffered_length += result;
    }
    else
    { // Append incoming data to the heap buffer.
        char* new_buffer = nullptr;
        if (buffered_length + result > buffer_capacity)
        { // The current buffer, whether inline or on the heap, is too small.
            // Double the capacity.
            if (buffer_capacity == 0)
                buffer_capacity = lfrp_elem_buffer_size * 2;     // Start at twice the inline buffer capacity.
            while (buffer_capacity < buffered_length + result)
            {
                buffer_capacity = buffer_capacity * 2;
            }
            new_buffer = new char[buffer_capacity];

            if (buffered_length > lfrp_elem_buffer_size)
            { // The heap buffer holds the existing data.
                memcpy(new_buffer, buffer_ptr, buffered_length);
                memcpy(&(new_buffer[buffered_length]), data_ptr, result);
                delete[] buffer_ptr;
                buffer_ptr = new_buffer;
            }
            else
            { // The inline buffer holds the existing data.
                memcpy(new_buffer, inline_buffer, buffered_length);
                memcpy(&(new_buffer[buffered_length]), data_ptr, result);
                buffer_ptr = new_buffer;
            }
        }
        else
        { // The heap buffer has room for the incoming data.
            memcpy(&(buffer_ptr[buffered_length]), data_ptr, result);
        }

        buffered_length = buffered_length + result;
    }

    return true;
}

bool remove_data_from_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* destination_buffer, int& packet_length)
{
    // Slide the unconsumed suffix to the front. A null destination is used when the
    // caller has already handled those bytes and only needs to advance the stream.
    if (packet_length <= 0 || buffered_length < packet_length)
        return false;

    if (buffered_length > lfrp_elem_buffer_size)
    {
        if (destination_buffer)
            memcpy(destination_buffer, buffer_ptr, packet_length);
        if (buffered_length - packet_length > lfrp_elem_buffer_size)
        { // Keep the data in the heap buffer.
            memmove(buffer_ptr, &(buffer_ptr[packet_length]), buffered_length - packet_length);
        }
        else
        { // Move the data to the inline buffer.
            memcpy(inline_buffer, &(buffer_ptr[packet_length]), buffered_length - packet_length);
            delete[] buffer_ptr;
            buffer_ptr = nullptr;
            buffer_capacity = 0;
        }
    }
    else
    {
        if (destination_buffer)
            memcpy(destination_buffer, inline_buffer, packet_length);
        memmove(inline_buffer, &(inline_buffer[packet_length]), buffered_length - packet_length);
    }

    buffered_length -= packet_length;
    packet_length = 0;

    return true;
}
} // namespace

int parse_packet_header(lfrp_socket* socket_state)
{
    if (socket_state->type_code == packet_type_unknown)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_header)
        {
            int* stream_buffer = (int*)get_socket_buffer(socket_state);
            if (stream_buffer[0] == lfrp_magic_number)
            {
                socket_state->type_code = stream_buffer[1];
                socket_state->packet_length = stream_buffer[2];
            }
            else
            {
                // Public services may receive scanner traffic such as "Cookie: mstshash = Administr".
                return -110;
            }
        }
    }

    if (socket_state->type_code == packet_type_auth_server || socket_state->type_code == packet_type_auth_visitor)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_auth)
        {
            int* stream_buffer = (int*)get_socket_buffer(socket_state);
            socket_state->service_number = stream_buffer[3];
        }
    }
    else if (socket_state->type_code >= packet_type_data_begin && socket_state->type_code <= packet_type_data_end)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_data)
        {
            int* stream_buffer = (int*)get_socket_buffer(socket_state);
            socket_state->socket_id = stream_buffer[3];
            socket_state->packet_sequence = stream_buffer[4];
        }
    }
    else if (socket_state->type_code >= packet_type_tunnel_begin && socket_state->type_code <= packet_type_tunnel_end)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_header)
        {
            // Tunnel control messages have no fields beyond the base header.
        }
    }
    else if (socket_state->type_code == packet_type_heartbeat)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_header)
        {
            // Heartbeats have no role, connection ID, or payload to extract.
        }
    }

    return 0;
}

char* get_socket_buffer(lfrp_socket* socket_state)
{
    if (socket_state->buffered_length > lfrp_elem_buffer_size)
    {
        return socket_state->buffer_ptr;
    }
    else
    {
        return socket_state->inline_buffer;
    }
}

namespace
{
char* get_wire_buffer(lfrp_socket& socket_state)
{
    if (socket_state.wire_buffered_length > lfrp_elem_buffer_size)
        return socket_state.wire_buffer_ptr;
    return socket_state.inline_wire_buffer;
}

void append_wire_bytes(lfrp_socket& socket_state, char* data, int count)
{
    socket_state.last_receive_seconds = get_current_seconds();
    add_data_to_socket_buffer(socket_state.inline_wire_buffer, socket_state.wire_buffer_ptr,
                               socket_state.wire_buffered_length, socket_state.wire_buffer_capacity, data, count);
}

void consume_wire_bytes(lfrp_socket& socket_state, int count)
{
    remove_data_from_socket_buffer(socket_state.inline_wire_buffer, socket_state.wire_buffer_ptr,
                                    socket_state.wire_buffered_length, socket_state.wire_buffer_capacity, nullptr, count);
}

void append_plain_packet(lfrp_socket& socket_state, char* wire_bytes, int wire_length, int packet_length)
{
    // Keep only the length from the decoded header. Copying the padded wire length
    // would put AES padding in front of the next decoded packet or in its payload.
    const auto decrypted = decrypt_packet_bytes(wire_bytes, wire_length);
    char* plaintext = decrypted ? reinterpret_cast<char*>(decrypted.get()) : wire_bytes;
    add_data_to_socket_buffer(socket_state.inline_buffer, socket_state.buffer_ptr,
                               socket_state.buffered_length, socket_state.buffer_capacity, plaintext, packet_length);
}
} // namespace

void queue_wire_packet(lfrp_socket& socket_state, send_buffer& packet)
{
    // Queueing hands the allocation to the socket. The send path or teardown frees it.
    encrypt_buffer(packet);
    socket_state.send_queue.push_back(packet);
}

int add_packet_recv_data(lfrp_socket* socket_state, char* data, int count)
{
    // One recv can contain part of a frame, several frames, or both. Decode as many
    // complete frames as possible and preserve the raw suffix for the next recv.
    append_wire_bytes(*socket_state, data, count);
    const int available = socket_state->wire_buffered_length;
    char* wire_bytes = get_wire_buffer(*socket_state);
    int consumed = 0;

    while (consumed < available)
    {
        int type_code = packet_type_unknown;
        int packet_length = 0;
        const int wire_length = parse_wire_packet_header(wire_bytes + consumed, available - consumed,
                                                         type_code, packet_length);
        if (wire_length < 0)
            return wire_length;
        if (wire_length == 0 || wire_length > available - consumed)
            break;

        append_plain_packet(*socket_state, wire_bytes + consumed, wire_length, packet_length);
        consumed += wire_length;
    }

    consume_wire_bytes(*socket_state, consumed);
    const int result = parse_packet_header(socket_state);
    return result < 0 ? result : count;
}

int lfrp_recv(lfrp_socket* socket_state, record_type)
{
    if (socket_state == nullptr)
        return 0;

    char data[lfrp_recv_buffer_size];
    const int count = recv(socket_state->sock, data, lfrp_recv_buffer_size, 0);
    if (count <= 0)
        return count;
    return add_packet_recv_data(socket_state, data, count);
}

int add_tunnel_recv_data(lfrp_socket* socket_state, char* data, int count, tunnel_receive_stage stage)
{
    // The relay decodes registration for routing. Once it reaches a data or control
    // frame on an established link, the wire-forwarding path takes over from that byte.
    append_wire_bytes(*socket_state, data, count);
    const int available = socket_state->wire_buffered_length;
    char* wire_bytes = get_wire_buffer(*socket_state);
    int consumed = 0;

    while (consumed < available)
    {
        int type_code = packet_type_unknown;
        int packet_length = 0;
        const int wire_length = parse_wire_packet_header(wire_bytes + consumed, available - consumed,
                                                         type_code, packet_length);
        if (wire_length < 0)
            return wire_length;
        if (wire_length == 0)
            break;

        const bool registration = type_code == packet_type_auth_server || type_code == packet_type_auth_visitor;
        const bool heartbeat = type_code == packet_type_heartbeat;
        // Both control types have fixed lengths. Reject an invalid registration
        // header immediately instead of waiting for a body that cannot be valid.
        if ((registration && packet_length != lfrp_pack_size_auth) ||
            (heartbeat && packet_length != lfrp_pack_size_header) ||
            (stage == tunnel_receive_stage::awaiting_auth && !registration && !heartbeat))
            return -110;
        if (wire_length > available - consumed)
            break;

        if (registration)
        {
            append_plain_packet(*socket_state, wire_bytes + consumed, wire_length, packet_length);
            consumed += wire_length;
            // Stop at the first registration so the caller can pair the endpoints.
            // Payload bytes coalesced with it remain here for the new owner to forward.
            break;
        }
        if (!heartbeat)
            break;

        // A heartbeat can arrive before login and does not establish the connection.
        consumed += wire_length;
    }

    consume_wire_bytes(*socket_state, consumed);
    const int result = parse_packet_header(socket_state);
    // Negative service numbers are reserved for internal routing state.
    if ((socket_state->type_code == packet_type_auth_server || socket_state->type_code == packet_type_auth_visitor) &&
        socket_state->service_number < 0)
        return -110;
    return result < 0 ? result : count;
}

int lfrp_tunnel_recv(lfrp_socket* socket_state, tunnel_receive_stage stage)
{
    if (socket_state == nullptr)
        return 0;

    char data[lfrp_recv_buffer_size];
    const int count = recv(socket_state->sock, data, lfrp_recv_buffer_size, 0);
    if (count <= 0)
        return count;
    return add_tunnel_recv_data(socket_state, data, count, stage);
}

void fetch_one_packet(lfrp_socket* socket_state, char* destination_buffer)
{
    if (remove_data_from_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, destination_buffer, socket_state->packet_length))
    {
        socket_state->type_code = packet_type_unknown;

        // Parse the next packet after consuming this one so coalesced packets can be processed in order.
        parse_packet_header(socket_state);
    }
}

bool move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket)
{
    // On the endpoint side, move a decoded frame to the business socket's queue.
    // The writer skips the LFRP data header so the original TCP peer sees only its payload.
    bool send_to_destination = false;
    if (source_socket->buffered_length >= source_socket->packet_length && source_socket->packet_length > 0)
    {
        if (destination_socket)
        {
            send_buffer buf;
            buf.byte_length = source_socket->packet_length;
            buf.buffer_ptr = new char[source_socket->packet_length];
            fetch_one_packet(source_socket, buf.buffer_ptr);
            destination_socket->send_queue.push_back(buf);
            send_to_destination = true;

            int type_code, payload_packet_length, socket_id, sequence;
            get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
            lfrp_print_info("%s %s,%d: socketID %d trans pack from sockID %d to sockID %d type %d size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, \
                socket_id, source_socket->sock, destination_socket->sock, type_code, payload_packet_length, sequence);

            // Forward multiple buffered packets in one pass.
            parse_packet_header(source_socket);
            if (source_socket->type_code >= packet_type_data_begin && source_socket->type_code <= packet_type_data_end)
            {
                move_send_packet(source_socket, destination_socket);
            }
            else if (source_socket->type_code >= packet_type_tunnel_begin && source_socket->type_code <= packet_type_tunnel_end)
            {
                move_send_packet(source_socket, destination_socket);
            }
            else if (source_socket->type_code == packet_type_heartbeat)
            { // Consume any intervening heartbeat and continue.
                drop_one_packet(source_socket);
                parse_packet_header(source_socket);
                move_send_packet(source_socket, destination_socket);
            }
        }
    }
    return send_to_destination;
}

bool move_send_wire_packets(lfrp_socket* source_socket, lfrp_socket* destination_socket)
{
    // Relay only complete frames. Both proxies use the same packet format and key,
    // so the destination queue can send their original encoded bytes unchanged.
    // Heartbeats are consumed at the relay because they describe the source tunnel's health.
    const int available = source_socket->wire_buffered_length;
    char* wire_bytes = get_wire_buffer(*source_socket);
    int consumed = 0;
    bool queued = false;

    while (consumed < available)
    {
        int type_code = packet_type_unknown;
        int packet_length = 0;
        const int wire_length = parse_wire_packet_header(wire_bytes + consumed, available - consumed,
                                                         type_code, packet_length);
        if (wire_length <= 0 || wire_length > available - consumed)
            break;

        if (type_code != packet_type_heartbeat)
        {
            send_buffer packet;
            packet.byte_length = wire_length;
            packet.buffer_ptr = new char[wire_length];
            std::memcpy(packet.buffer_ptr, wire_bytes + consumed, wire_length);
            destination_socket->send_queue.push_back(packet);
            queued = true;
        }
        consumed += wire_length;
    }

    consume_wire_bytes(*source_socket, consumed);
    return queued;
}

void drop_one_packet(lfrp_socket* socket_state)
{
    if (socket_state->packet_length > lfrp_recv_buffer_size + lfrp_pack_size_header_max)
    {
        char* buffer_ptr = new char[socket_state->packet_length];
        fetch_one_packet(socket_state, buffer_ptr);
        delete[] buffer_ptr;
    }
    else
    { // Use stack storage to avoid a heap allocation.
        char buffer[lfrp_recv_buffer_size + lfrp_pack_size_header_max];
        fetch_one_packet(socket_state, buffer);
    }
}
