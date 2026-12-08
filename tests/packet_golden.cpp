#include "core/crypto/aes.h"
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
        encrypt_buffer(packet);
        const auto actual_encrypted = to_hex(packet);
        if (actual_encrypted != encrypted)
        {
            std::cerr << "Encrypted packet: expected " << encrypted << ", got " << actual_encrypted << '\n';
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
    aes_cipher::initialize_global_key("lfrp-local-test!");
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
