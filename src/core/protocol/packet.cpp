#include "core/protocol/packet.h"
#include "core/crypto/aes.h"

#include <cstring>
#include <limits>

namespace
{
// Set to false in all three proxy programs for local plaintext debugging.
constexpr bool encrypt_tunnel_packets = true;

int wire_size(int packet_length)
{
    // Padding is present only on the wire. The header and the upstream TCP payload use
    // the original byte count, so a forwarded payload can end with real zero bytes.
    const int alignment = encrypt_tunnel_packets ? lfrp_aes_block_size : 1;
    const int padding = (alignment - packet_length % alignment) % alignment;
    if (packet_length > std::numeric_limits<int>::max() - padding)
        return -110;
    return packet_length + padding;
}
} // namespace

int parse_packet_header(char* buffer_ptr, int buffered_length, int& type_code, int& packet_length)
{
    if (buffered_length >= lfrp_pack_size_header)
    {
        int stream_buffer[3];
        std::memcpy(stream_buffer, buffer_ptr, sizeof(stream_buffer));
        if (stream_buffer[0] == lfrp_magic_number)
        {
            type_code = stream_buffer[1];
            packet_length = stream_buffer[2];
        }
        else
        {
            // Public services may receive scanner traffic such as "Cookie: mstshash = Administr".
            return -110;
        }
    }

    return 0;
}

void make_auth_packet(packet_buffer& buf, packet_type type, int service_number)
{
    // A registration tells the relay which end of a service pair this connection represents.
    // The default shared-key format carries no cryptographic proof of peer identity.
    buf.buffer_ptr = new char[lfrp_pack_size_auth];
    buf.byte_length = lfrp_pack_size_auth;
    int* fields = reinterpret_cast<int*>(buf.buffer_ptr);
    fields[0] = lfrp_magic_number;
    fields[1] = type;
    fields[2] = lfrp_pack_size_auth;
    fields[3] = service_number;
}

void make_data_begin_packet(packet_buffer& buf, int socket_id, int sequence)
{
    // The server opens an upstream TCP connection when it receives this frame.
    // Subsequent payload and end frames refer to the same logical connection ID.
    buf.buffer_ptr = new char[lfrp_pack_size_data_beg];
    buf.byte_length = lfrp_pack_size_data_beg;
    int* fields = reinterpret_cast<int*>(buf.buffer_ptr);
    fields[0] = lfrp_magic_number;
    fields[1] = packet_type_data_begin;
    fields[2] = lfrp_pack_size_data_beg;
    fields[3] = socket_id;
    fields[4] = sequence;
}

void make_data_packet(packet_buffer& buf, int socket_id, int sequence, const char* data, int count)
{
    buf.byte_length = lfrp_pack_size_data + count;
    buf.buffer_ptr = new char[buf.byte_length];
    int* fields = reinterpret_cast<int*>(buf.buffer_ptr);
    fields[0] = lfrp_magic_number;
    fields[1] = packet_type_data;
    fields[2] = buf.byte_length;
    fields[3] = socket_id;
    fields[4] = sequence;
    std::memcpy(buf.buffer_ptr + lfrp_pack_size_data, data, count);
}

void make_heartbeat_packet(packet_buffer& buf)
{
    buf.buffer_ptr = new char[lfrp_pack_size_header];
    buf.byte_length = lfrp_pack_size_header;
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_heartbeat;
    data_ptr[2] = buf.byte_length;
}

void make_data_end_packet(packet_buffer& buf,int socket_id, int sequence)
{
    buf.buffer_ptr = new char[lfrp_pack_size_data];
    buf.byte_length = lfrp_pack_size_data;
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_data_end;
    data_ptr[2] = buf.byte_length;
    data_ptr[3] = socket_id; // socket_state->socket_id;
    data_ptr[4] = sequence; // socket_state->packet_sequence;
}

void make_tunnel_end_packet(packet_buffer& buf)
{
    buf.buffer_ptr = new char[lfrp_pack_size_header];
    buf.byte_length = lfrp_pack_size_header;
    int* data_ptr = (int*)buf.buffer_ptr;
    data_ptr[0] = lfrp_magic_number;
    data_ptr[1] = packet_type_tunnel_end;
    data_ptr[2] = buf.byte_length;
}

void initialize_packet_encryption(const char* key)
{
    if (encrypt_tunnel_packets)
        aes_cipher::initialize_global_key(key);
}

void encrypt_buffer(packet_buffer& buf)
{
    if (!encrypt_tunnel_packets || buf.byte_length <= 0)
        return;

    // Replace the owned plaintext allocation with the padded wire representation.
    // The legacy format encrypts individual blocks and carries no integrity tag.
    int encrypted_length = 0;
    aes_cipher cipher;
    char* encrypted_buffer_ptr = (char*)cipher.encrypt(buf.buffer_ptr, buf.byte_length, encrypted_length, true);
    delete[] buf.buffer_ptr;
    buf.buffer_ptr = encrypted_buffer_ptr;
    buf.byte_length = encrypted_length;
}

std::unique_ptr<unsigned char[]> decrypt_packet_bytes(char* wire_bytes, int wire_length)
{
    if (!encrypt_tunnel_packets)
        return nullptr;

    int decrypted_length = 0;
    aes_cipher cipher;
    return std::unique_ptr<unsigned char[]>(
        static_cast<unsigned char*>(cipher.decrypt(wire_bytes, wire_length, decrypted_length)));
}

int parse_wire_packet_header(char* wire_bytes, int available, int& type_code, int& packet_length)
{
    // The base header fits in the first AES block. Inspect it to find the frame boundary
    // before waiting for the payload. The caller decides when the whole frame is available.
    const int header_length = wire_size(lfrp_pack_size_header);
    if (available < header_length)
        return 0;

    const auto header = decrypt_packet_bytes(wire_bytes, header_length);
    char* header_bytes = header ? reinterpret_cast<char*>(header.get()) : wire_bytes;
    const int result = parse_packet_header(header_bytes, header_length, type_code, packet_length);
    if (result < 0 || packet_length < lfrp_pack_size_header)
        return -110;
    return wire_size(packet_length);
}

void get_info_from_buffer(packet_buffer& buf, int& type_code, int& byte_length, int& socket_id, int& sequence)
{
    type_code = packet_type_unknown;
    socket_id = -1;
    byte_length = 0;
    sequence = 0;
    if (buf.byte_length > lfrp_pack_size_header)
    {
        int* data_ptr = (int*)buf.buffer_ptr;
        type_code = data_ptr[1];
        byte_length = data_ptr[2];
        if (type_code == packet_type_auth_server || type_code == packet_type_auth_visitor)
        {
            if (byte_length >= lfrp_pack_size_auth)
            {
                int service_number = data_ptr[3];
            }
        }
        else if (type_code >= packet_type_data_begin && type_code <= packet_type_data_end)
        {
            if (byte_length >= lfrp_pack_size_data)
            {
                socket_id = data_ptr[3];
                sequence = data_ptr[4];
            }
        }
        else if (type_code >= packet_type_tunnel_begin && type_code <= packet_type_tunnel_end)
        {
            if (byte_length >= lfrp_pack_size_header)
            {
                // nothing to get
            }
        }
        else if (type_code == packet_type_heartbeat)
        {
            if (byte_length >= lfrp_pack_size_header)
            {
                // nothing to get
            }
        }
    }
}
