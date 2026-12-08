#include "io/sequence_state.h"
#include "platform/socket_ops.h"

#include <cstdlib>


static sequence_map map_seq;
// The select loop owns this map. The two endpoints start in different ranges so
// a packet trace can identify the direction of a logical connection's traffic.
int get_next_sequence(sequence_kind type_code, int socket_id)
{
    // Invalid and newly established connections have sequence number zero.
    if (socket_id == invalid_socket)
    {
        return 0;
    }

    int result_sequence = 0;
    sequence_map::iterator iter = map_seq.find(socket_id);
    if (iter == map_seq.end())
    {
        int sequence_start = 0;
        if (type_code == seq_client)
        {
            sequence_start = lfrp_seq_client_beg;
        }
        else
        {
            sequence_start = lfrp_seq_server_beg;
        }
        result_sequence = sequence_start;
        map_seq.insert(std::make_pair(socket_id, sequence_start+1));
    }
    else
    {
        result_sequence = iter->second;
        iter->second++;
    }
    return result_sequence;
}

void remove_sequence_key(int socket_id)
{
    // Select can use the native descriptor as its connection ID. Clear the counter
    // on close so a descriptor reused by the OS starts a fresh sequence.
    sequence_map::iterator iter = map_seq.find(socket_id);
    if (iter != map_seq.end())
    {
        map_seq.erase(iter);
    }
}
