#include "core/protocol/packet.h"

#include <iomanip>
#include <iostream>
#include <sstream>

namespace
{
std::string to_hex(const packet_buffer& packet)
{
    std::ostringstream hex;
    for (int index = 0; index < packet.byte_length; ++index)
    {
        const auto byte = static_cast<unsigned char>(packet.buffer_ptr[index]);
        hex << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned int>(byte);
    }
    return hex.str();
}

bool expect_packet(packet_buffer& packet, const char* plain, const char* encrypted = nullptr)
{
    const auto actual_plain = to_hex(packet);
    bool matched = actual_plain == plain;
    if (!matched)
        std::cerr << "Packet bytes: expected " << plain << ", got " << actual_plain << '\n';

    if (encrypted)
    {
        const int plain_length = packet.byte_length;
        encrypt_buffer(packet);
        const auto actual_encrypted = to_hex(packet);
        if (actual_encrypted != encrypted)
        {
            std::cerr << "Encrypted packet: expected " << encrypted << ", got " << actual_encrypted << '\n';
            matched = false;
        }

        int type_code = packet_type_unknown;
        int packet_length = 0;
        const int partial_header = parse_wire_packet_header(packet.buffer_ptr, lfrp_pack_size_header - 1,
                                                            type_code, packet_length);
        const int wire_length = parse_wire_packet_header(packet.buffer_ptr, packet.byte_length,
                                                         type_code, packet_length);
        if (partial_header != 0 || wire_length != packet.byte_length || packet_length != plain_length)
        {
            std::cerr << "Wire header length does not match the received packet\n";
            matched = false;
        }
    }
    delete[] packet.buffer_ptr;
    packet = {};
    return matched;
}
} // namespace

int main()
{
    initialize_packet_encryption("lfrp-local-test!");
    packet_buffer packet;

    make_auth_packet(packet, packet_type_auth_server, 1);
    if (!expect_packet(packet, "effeeffe010000001000000001000000"))
        return 1;
    make_auth_packet(packet, packet_type_auth_visitor, 1);
    if (!expect_packet(packet, "effeeffe020000001000000001000000"))
        return 1;
    make_data_begin_packet(packet, 42, 7);
    if (!expect_packet(packet, "effeeffe64000000140000002a00000007000000"))
        return 1;

    // Byte sequences recorded from c1c8e07 with the local test key above.
    make_heartbeat_packet(packet);
    if (!expect_packet(packet, "effeeffe030000000c000000", "e6b00c87a14bcdf42f152b8838782f61"))
        return 1;
    make_data_end_packet(packet, 42, 7);
    if (!expect_packet(packet, "effeeffee7030000140000002a00000007000000",
                       "3726c767b202c0839472ee4ae7c2164c9040ed1bb18790190ae8f22c8db7ee74"))
        return 1;
    make_tunnel_end_packet(packet);
    if (!expect_packet(packet, "effeeffecf0700000c000000", "11d7b18415a8e87e9724b57a0944cd05"))
        return 1;
    std::cout << "PASS baseline packet bytes and AES ciphertext\n";
    return 0;
}
