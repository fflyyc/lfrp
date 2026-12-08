#pragma once

#include "io/socket_state.h"

class socket_pair
{
public:
    socket_pair()
        :server_side(nullptr), visitor_side(nullptr)
    {}
    lfrp_socket* server_side;
    lfrp_socket* visitor_side;
};
typedef std::map<int, socket_pair> socket_pair_map;       // The tunnel indexes socket pairs by service number.
typedef socket_pair_map::iterator socket_pair_iterator;

void close_server_socket(socket_pair& pair);
void close_visitor_socket(socket_pair& pair);
