#include "core/protocol/packet.h"
#include "core/crypto/aes.h"

int parse_packet_header(char* buffer_ptr, int buffered_length, int& type_code, int& packet_length)
{
    if (buffered_length >= lfrp_pack_size_header)
    {
        int* stream_buffer = (int*)buffer_ptr;
        if (stream_buffer[0] == lfrp_magic_number)
        {
            type_code = stream_buffer[1];
            packet_length = stream_buffer[2];
        }
        else
        {
            // 公网上会有网络扫描，类似Cookie: mstshash = Administr
            return -110;
        }
    }

    return 0;
}

void make_auth_packet(packet_buffer& buf, packet_type type, int service_number)
{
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
    buf.buffer_ptr = new char[lfrp_pack_size_data_beg];
    buf.byte_length = lfrp_pack_size_data_beg;
    int* fields = reinterpret_cast<int*>(buf.buffer_ptr);
    fields[0] = lfrp_magic_number;
    fields[1] = packet_type_data_begin;
    fields[2] = lfrp_pack_size_data_beg;
    fields[3] = socket_id;
    fields[4] = sequence;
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

void encrypt_buffer(packet_buffer& buf)
{
    if (buf.byte_length <= 0)
        return;

    int encrypted_length = 0;
    aes_cipher cipher;
    char* encrypted_buffer_ptr = (char*)cipher.encrypt(buf.buffer_ptr, buf.byte_length, encrypted_length, true);
    delete[] buf.buffer_ptr;
    buf.buffer_ptr = encrypted_buffer_ptr;
    buf.byte_length = encrypted_length;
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
