#include "io/packet_stream.h"
#include "io/sequence_state.h"

#include <algorithm>
#include <climits>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace
{
using bytes = std::vector<char>;

void require(bool passed, const char* message)
{
    if (!passed)
        throw std::runtime_error(message);
}

bytes packet_bytes(const packet_buffer& packet)
{
    return {packet.buffer_ptr, packet.buffer_ptr + packet.byte_length};
}

bytes take_packet(packet_buffer& packet)
{
    std::unique_ptr<char[]> owner(packet.buffer_ptr);
    auto result = packet_bytes(packet);
    packet = {};
    return result;
}

bytes wire_packet(const bytes& plaintext)
{
    packet_buffer frame;
    frame.byte_length = static_cast<int>(plaintext.size());
    frame.buffer_ptr = new char[frame.byte_length];
    std::copy(plaintext.begin(), plaintext.end(), frame.buffer_ptr);
    encrypt_buffer(frame);
    return take_packet(frame);
}

bytes data_packet(int payload_length, int sequence = 7)
{
    const int length = lfrp_pack_size_data + payload_length;
    const int fields[] = {static_cast<int>(lfrp_magic_number), packet_type_data, length, 42, sequence};
    bytes payload(length);
    std::memcpy(payload.data(), fields, sizeof(fields));
    for (int index = lfrp_pack_size_data; index < length; ++index)
        payload[index] = static_cast<char>((index + sequence) % 256);
    return payload;
}

void append(bytes& target, const bytes& packet)
{
    target.insert(target.end(), packet.begin(), packet.end());
}

void expect_received(lfrp_socket& receiver, const bytes& expected, int sequence)
{
    require(receiver.type_code == packet_type_data && receiver.socket_id == 42 &&
                receiver.packet_sequence == sequence, "received metadata differs");
    require(receiver.packet_length == static_cast<int>(expected.size()), "received length differs");
    bytes actual(expected.size());
    fetch_one_packet(&receiver, actual.data());
    require(actual == expected, "received bytes differ");
}

void padding_and_headers(bool plaintext)
{
    const int header_size = plaintext ? lfrp_pack_size_header : 16;
    for (int size : {0, 1, 11, 12, 13, 15, 16, 17, 255, 256, 257})
    {
        const auto packet = data_packet(size);
        auto wire = wire_packet(packet);
        const int length = static_cast<int>(packet.size());
        const int expected_size = plaintext ? length : (length + 15) / 16 * 16;
        require(static_cast<int>(wire.size()) == expected_size, "unexpected wire padding");
        require((wire == packet) == plaintext, "unexpected on-wire encryption mode");

        int type = packet_type_unknown;
        int decoded_length = 0;
        for (int prefix = 0; prefix < header_size; ++prefix)
            require(parse_wire_packet_header(wire.data(), prefix, type, decoded_length) == 0,
                    "partial header must wait for more bytes");
        require(parse_wire_packet_header(wire.data(), header_size, type, decoded_length) == expected_size &&
                    type == packet_type_data && decoded_length == length, "decoded header differs");
    }
}

void invalid_headers(bool plaintext)
{
    auto packet = data_packet(0);
    const int bad_magic = 0;
    std::memcpy(packet.data(), &bad_magic, sizeof(bad_magic));
    auto wire = wire_packet(packet);
    int type = packet_type_unknown;
    int length = 0;
    require(parse_wire_packet_header(wire.data(), static_cast<int>(wire.size()), type, length) < 0,
            "bad magic accepted");
    auto receiver = std::make_unique<lfrp_socket>();
    require(add_packet_recv_data(receiver.get(), wire.data(), static_cast<int>(wire.size())) < 0 &&
                receiver->buffered_length == 0, "bad frame reached receive buffer");

    packet = data_packet(0);
    for (int bad_length : {INT_MIN, -1, 0, lfrp_pack_size_header - 1, INT_MAX})
    {
        if (plaintext && bad_length == INT_MAX)
            continue;
        std::memcpy(packet.data() + 2 * sizeof(int), &bad_length, sizeof(bad_length));
        wire = wire_packet(packet);
        require(parse_wire_packet_header(wire.data(), static_cast<int>(wire.size()), type, length) < 0,
                "invalid encoded length accepted");
    }
}

void scanner_text_is_rejected(bool plaintext)
{
    // Example from the receiver's bad-magic comment. These are raw TCP bytes.
    char input[] = "Cookie: mstshash = Administr\r\n";
    const int header_size = plaintext ? lfrp_pack_size_header : 16;
    const int prefix_size = header_size - 1;
    const int input_size = sizeof(input) - 1;
    auto receiver = std::make_unique<lfrp_socket>();
    int (*const receivers[])(lfrp_socket*, char*, int) = {
        add_packet_recv_data,
        [](lfrp_socket* socket_state, char* data, int count) {
            return add_tunnel_recv_data(socket_state, data, count, tunnel_receive_stage::awaiting_auth);
        },
    };
    for (auto receive : receivers)
    {
        receiver->clear_buffer();
        require(receive(receiver.get(), input, prefix_size) == prefix_size &&
                    receiver->buffered_length == 0, "incomplete scanner text should wait for the rest of the header");
        require(receive(receiver.get(), input + prefix_size, input_size - prefix_size) < 0 &&
                    receiver->buffered_length == 0 && receiver->packet_length == 0,
                "scanner text was treated as an LFRP frame");
    }
}

void tunnel_rejects_invalid_first_frame(bool)
{
    auto receiver = std::make_unique<lfrp_socket>();
    auto data = wire_packet(data_packet(1));
    require(add_tunnel_recv_data(receiver.get(), data.data(), static_cast<int>(data.size()),
                tunnel_receive_stage::awaiting_auth) < 0 &&
                receiver->buffered_length == 0 && receiver->service_number == -1,
            "data before authentication was not rejected");

    receiver->clear_buffer();
    const int fields[] = {static_cast<int>(lfrp_magic_number), packet_type_auth_visitor, lfrp_pack_size_header};
    bytes short_auth(lfrp_pack_size_header);
    std::memcpy(short_auth.data(), fields, sizeof(fields));
    auto wire = wire_packet(short_auth);
    require(add_tunnel_recv_data(receiver.get(), wire.data(), static_cast<int>(wire.size()),
                tunnel_receive_stage::awaiting_auth) < 0 &&
                receiver->buffered_length == 0 && receiver->service_number == -1,
            "authentication without a service number was not rejected");

    receiver->clear_buffer();
    // Only the header arrived. Its registration length is already invalid, so
    // the receiver should fail before waiting for the advertised body.
    const int oversized_length = 64;
    std::memcpy(short_auth.data() + 2 * sizeof(int), &oversized_length, sizeof(oversized_length));
    wire = wire_packet(short_auth);
    require(add_tunnel_recv_data(receiver.get(), wire.data(), static_cast<int>(wire.size()),
                tunnel_receive_stage::awaiting_auth) < 0 && receiver->buffered_length == 0,
            "oversized registration header was not rejected immediately");

    receiver->clear_buffer();
    packet_buffer registration;
    make_auth_packet(registration, packet_type_auth_server, -1);
    wire = wire_packet(take_packet(registration));
    require(add_tunnel_recv_data(receiver.get(), wire.data(), static_cast<int>(wire.size()),
                tunnel_receive_stage::awaiting_auth) < 0, "reserved service number accepted");
}

void fragmented_and_coalesced(bool)
{
    const auto first = data_packet(37, 7);
    const auto second = data_packet(16, 8);
    const auto first_wire = wire_packet(first);
    auto stream = first_wire;
    append(stream, wire_packet(second));
    auto receiver = std::make_unique<lfrp_socket>();
    const int total_length = static_cast<int>(stream.size());
    for (int split = 1; split <= total_length; ++split)
    {
        receiver->clear_buffer();
        require(add_packet_recv_data(receiver.get(), stream.data(), split) == split, "first TCP fragment failed");
        if (split < static_cast<int>(first_wire.size()))
            require(receiver->buffered_length == 0, "partial packet became visible");
        if (split < total_length)
            require(add_packet_recv_data(receiver.get(), stream.data() + split, total_length - split) == total_length - split,
                    "remaining TCP fragment failed");
        expect_received(*receiver, first, 7);
        expect_received(*receiver, second, 8);
        require(receiver->buffered_length == 0 && receiver->wire_buffered_length == 0, "stream left bytes behind");
    }
}

void tunnel_auth_and_forwarding(bool)
{
    auto receiver = std::make_unique<lfrp_socket>();
    auto destination = std::make_unique<lfrp_socket>();
    packet_buffer frame;
    make_heartbeat_packet(frame);
    auto input = wire_packet(take_packet(frame));
    make_auth_packet(frame, packet_type_auth_visitor, 19);
    append(input, wire_packet(take_packet(frame)));
    const auto first_wire = wire_packet(data_packet(21));
    const auto second_wire = wire_packet(data_packet(33));
    make_heartbeat_packet(frame);
    append(input, first_wire);
    append(input, wire_packet(take_packet(frame)));
    append(input, second_wire);
    const int length = static_cast<int>(input.size());

    const auto stage = tunnel_receive_stage::awaiting_auth;
    require(add_tunnel_recv_data(receiver.get(), input.data(), 5, stage) == 5 &&
                receiver->type_code == packet_type_unknown, "fragmented login was parsed early");
    require(add_tunnel_recv_data(receiver.get(), input.data() + 5, length - 5, stage) == length - 5 &&
                receiver->type_code == packet_type_auth_visitor && receiver->service_number == 19,
            "login metadata differs");
    drop_one_packet(receiver.get());
    require(move_send_wire_packets(receiver.get(), destination.get()), "tunnel did not forward complete frames");
    require(destination->send_queue.size() == 2 && receiver->wire_buffered_length == 0,
            "tunnel did not consume heartbeat and both data frames");
    require(packet_bytes(destination->send_queue[0]) == first_wire &&
                packet_bytes(destination->send_queue[1]) == second_wire, "tunnel altered the forwarded bytes or order");
}

void large_buffers_and_reset(bool)
{
    const auto packet = data_packet(lfrp_elem_buffer_size + 513);
    auto wire = wire_packet(packet);
    auto receiver = std::make_unique<lfrp_socket>();
    const int length = static_cast<int>(wire.size());
    const int prefix = lfrp_elem_buffer_size + 1;
    require(add_packet_recv_data(receiver.get(), wire.data(), prefix) == prefix && receiver->wire_buffer_ptr,
            "partial frame did not grow wire buffer");
    require(add_packet_recv_data(receiver.get(), wire.data() + prefix, length - prefix) == length - prefix &&
                receiver->buffer_ptr && !receiver->wire_buffer_ptr, "decoder did not transfer the large frame");
    expect_received(*receiver, packet, 7);
    require(!receiver->buffer_ptr && receiver->buffer_capacity == 0, "draining did not return to inline storage");

    require(add_packet_recv_data(receiver.get(), wire.data(), prefix) == prefix, "second partial frame failed");
    receiver->clear_buffer();
    auto small_frame = wire_packet(data_packet(1, 8));
    const int small_length = static_cast<int>(small_frame.size());
    require(!receiver->wire_buffer_ptr && receiver->wire_buffered_length == 0 &&
                add_packet_recv_data(receiver.get(), small_frame.data(), small_length) == small_length,
            "reset did not clear the partial frame");
    expect_received(*receiver, data_packet(1, 8), 8);
}

void send_queue_retains_partial_offset(bool)
{
    auto sender = std::make_unique<lfrp_socket>();
    send_buffer first;
    make_heartbeat_packet(first);
    queue_wire_packet(*sender, first);
    send_buffer second;
    make_data_end_packet(second, 42, 7);
    queue_wire_packet(*sender, second);
    const auto expected = packet_bytes(second);
    delete[] sender->send_queue.front().buffer_ptr;
    sender->send_queue.front().buffer_ptr = nullptr;
    sender->send_queue.back().send_offset = 5;
    delete_buffer_items(sender->send_queue, 1);
    require(sender->send_queue.size() == 1 && sender->send_queue.front().send_offset == 5 &&
                packet_bytes(sender->send_queue.front()) == expected, "queue trimming changed the unsent frame");
}

void sequence_counters(bool)
{
    require(get_next_sequence(seq_client, 101) == lfrp_seq_client_beg, "client initial sequence differs");
    require(get_next_sequence(seq_server, 202) == lfrp_seq_server_beg, "server initial sequence differs");
    require(get_next_sequence(seq_client, 101) == lfrp_seq_client_beg + 1, "sequences interfered across sockets");
    require(get_next_sequence(seq_client, -1) == 0, "invalid socket received a sequence");
    remove_sequence_key(101);
    require(get_next_sequence(seq_client, 101) == lfrp_seq_client_beg, "reused socket did not reset its counter");
    remove_sequence_key(101);
    remove_sequence_key(202);
}
} // namespace

int main(int argc, char** argv)
{
    const bool plaintext = argc == 2 && std::string_view(argv[1]) == "--plaintext";
    if (argc != 1 && !plaintext)
        return 2;

    initialize_packet_encryption("lfrp-local-test!");
    const struct { const char* name; void (*run)(bool); } cases[] = {
        {"padding and partial headers", padding_and_headers},
        {"invalid headers and lengths", invalid_headers},
        {"reject scanner text across TCP fragments", scanner_text_is_rejected},
        {"reject invalid first tunnel frame", tunnel_rejects_invalid_first_frame},
        {"fragmented and coalesced data", fragmented_and_coalesced},
        {"tunnel login, heartbeat and forwarding", tunnel_auth_and_forwarding},
        {"large buffers and reset", large_buffers_and_reset},
        {"send queue partial offset", send_queue_retains_partial_offset},
        {"per-socket sequence counters", sequence_counters},
    };
    int failed = 0;
    for (const auto& test : cases)
    {
        try
        {
            test.run(plaintext);
            std::cout << "PASS " << test.name << '\n';
        }
        catch (const std::exception& error)
        {
            ++failed;
            std::cerr << "FAIL " << test.name << ": " << error.what() << '\n';
        }
    }
    return failed == 0 ? 0 : 1;
}
