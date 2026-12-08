#pragma once

#include <map>

enum sequence_kind
{
    seq_client = 0,
    seq_server
};

using sequence_map = std::map<int, int>;

int get_next_sequence(sequence_kind type_code, int socket_id);
void remove_sequence_key(int socket_id);

constexpr int lfrp_seq_client_beg = 10000;
constexpr int lfrp_seq_server_beg = 1000000;
