#include "io/packet_stream.h"
#include "core/crypto/aes.h"

#include <cstring>

namespace
{
bool add_data_to_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* data_ptr, int result)
{
    // 拷贝数据
    if (buffered_length + result <= lfrp_elem_buffer_size)
    { // 只用Buffer
        memcpy(&(inline_buffer[buffered_length]), data_ptr, result);
        buffered_length += result;
    }
    else
    { // 新数据存在buffer_ptr
        char* new_buffer = nullptr;
        if (buffered_length + result > buffer_capacity)
        { // 原存储不够（原先存Buffer或buffer_ptr）
            // 2倍扩张
            if (buffer_capacity == 0)
                buffer_capacity = lfrp_elem_buffer_size * 2;     // 初始2倍
            while (buffer_capacity < buffered_length + result)
            {
                buffer_capacity = buffer_capacity * 2;
            }
            new_buffer = new char[buffer_capacity];

            if (buffered_length > lfrp_elem_buffer_size)
            { // 原先数据存在buffer_ptr
                memcpy(new_buffer, buffer_ptr, buffered_length);
                memcpy(&(new_buffer[buffered_length]), data_ptr, result);
                delete[] buffer_ptr;
                buffer_ptr = new_buffer;
            }
            else
            { // 原先数据存在Buffer
                memcpy(new_buffer, inline_buffer, buffered_length);
                memcpy(&(new_buffer[buffered_length]), data_ptr, result);
                buffer_ptr = new_buffer;
            }
        }
        else
        { // 够的，肯定已经有buffer_ptr了，直接加数据即可
            memcpy(&(buffer_ptr[buffered_length]), data_ptr, result);
        }

        buffered_length = buffered_length + result;
    }

    return true;
}

bool remove_data_from_socket_buffer(char inline_buffer[], char*& buffer_ptr, int& buffered_length, int& buffer_capacity, char* destination_buffer, int& packet_length)
{
    if (packet_length <= 0 || buffered_length < packet_length)
        return false;

    if (buffered_length > lfrp_elem_buffer_size)
    {
        memcpy(destination_buffer, buffer_ptr, packet_length);
        if (buffered_length - packet_length > lfrp_elem_buffer_size)
        { //仍存buffer_ptr
            memmove(buffer_ptr, &(buffer_ptr[packet_length]), buffered_length - packet_length);
        }
        else
        { // 移到Buffer
            memcpy(inline_buffer, &(buffer_ptr[packet_length]), buffered_length - packet_length);
            delete[] buffer_ptr;
            buffer_ptr = nullptr;
            buffer_capacity = 0;
        }
    }
    else
    {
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
                // 公网上会有网络扫描，类似Cookie: mstshash = Administr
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
            // nothing added for Tun pack
        }
    }
    else if (socket_state->type_code == packet_type_heartbeat)
    {
        if (socket_state->buffered_length >= lfrp_pack_size_header)
        {
            // nothing added for Tun pack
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

char* get_socket_encrypted_buffer(lfrp_socket* socket_state)
{
    if (socket_state->encrypted_buffered_length > lfrp_elem_buffer_size)
    {
        return socket_state->encrypted_buffer_ptr;
    }
    else
    {
        return socket_state->inline_encrypted_buffer;
    }
}

int add_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result)
{
    socket_state->last_receive_seconds = get_current_seconds();
    lfrp_print_info("%s %s,%d: lfrp_recv recv pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
#ifdef lfrp_use_aes
    // 先加数据到编码缓存
    add_data_to_socket_buffer(socket_state->inline_encrypted_buffer, socket_state->encrypted_buffer_ptr, socket_state->encrypted_buffered_length, socket_state->encrypted_buffer_capacity, inline_buffer, result);
    if (socket_state->encrypted_buffered_length >= lfrp_aes_block_size)
    { // 有足够的解码数据了
        int packet_length = socket_state->encrypted_buffered_length / lfrp_aes_block_size * lfrp_aes_block_size;   // 取整块
        char* destination_buffer = new char[packet_length];
        if (destination_buffer)
        {
            int decrypted_packet_length = packet_length;
            if (remove_data_from_socket_buffer(socket_state->inline_encrypted_buffer, socket_state->encrypted_buffer_ptr, socket_state->encrypted_buffered_length, socket_state->encrypted_buffer_capacity, destination_buffer, packet_length))
            {
                aes_cipher cipher;
                int decrypted_length = 0;
                char* decrypted_data = (char*)cipher.decrypt(destination_buffer, decrypted_packet_length, decrypted_length);
                if (decrypted_data && decrypted_length >= lfrp_aes_block_size)   // 接触包至少有一个lfrp_aes_block_size，否则就是有问题
                {
                    bool add_header = false;
                    char* data_ptr = decrypted_data;
                    int data_length = decrypted_length;
                    if (socket_state->buffered_length < lfrp_pack_size_header)
                    { // 原先不够，拷贝包头大小过去解析，否则如果原先有头信息了，不需要拷贝节省性能
                        add_header = true;
                    }
                    // 一次可能收到多个包，循环处理
                    while (data_length >= lfrp_aes_block_size)
                    {
                        if (add_header)
                        { // 原先不够，拷贝包头大小过去解析，否则如果原先有头信息了，不需要拷贝节省性能
                            //lfrp_print_info("%s %s,%d: Add header size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, lfrp_pack_size_header);
                            add_data_to_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, data_ptr, lfrp_pack_size_header);
                            data_ptr += lfrp_pack_size_header;
                            data_length -= lfrp_pack_size_header;
                        }
                        int parse_result = parse_packet_header(socket_state);
                        if (parse_result < 0)
                        {
                            // 如果是非法包，长度不够到这里10s还没收到认证包会断开，长度足够进入这个逻辑需要跳出
                            lfrp_print_error("%s %s,%d: receive illegal Pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                            delete[] decrypted_data;
                            delete[] destination_buffer;
                            return parse_result;
                        }

                        int buffered_length = 0;
                        int packet_length = 0;
                        // Buffer里可能多个包，需要连到最后一个包上。取出最后一个包已经收到的数据，以及包大小
                        int packet_result = get_last_packet_length_info(socket_state, buffered_length, packet_length);
                        if (packet_result < 0)
                        {
                            // 如果服务有丢包，失败
                            lfrp_print_error("%s %s,%d: receive Pack error %d, the network has drop some packet\n", get_current_time_string(), __FUNCTION__, __LINE__, packet_result);
                            delete[] decrypted_data;
                            delete[] destination_buffer;
                            return parse_result;
                        }
                        if (buffered_length + data_length > packet_length)
                        { // 如果包收全了，解码包里才会有补码，跳过补码
                            int padding_length = ((packet_length + lfrp_aes_block_size - 1) / lfrp_aes_block_size) * lfrp_aes_block_size - packet_length;
                            //lfrp_print_info("%s %s,%d: aes fill size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, padding_length);
                            //if (padding_length)
                            {
                                int recovered_packet_length = packet_length - buffered_length; // 剩余包大小是整个包大小减去已经移到Buffer里的
                                if (recovered_packet_length > 0)
                                { // 剩余包还有内容，先填入
                                    //lfrp_print_info("%s %s,%d: Add recovered_packet_length size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, recovered_packet_length);
                                    add_data_to_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, data_ptr, recovered_packet_length);
                                }
                                data_ptr = data_ptr + recovered_packet_length + padding_length;
                                data_length = data_length - recovered_packet_length - padding_length;
                            }

                            // 剩余data_length是下个包，继续解析
                            add_header = true;  // 下个包需要先添加包头
                            //continue;
                        }
                        else
                        {
                            // 如果包还没收全或正好收全，不会碰到补码，直接添加
                            if (data_length)
                            {
                                //lfrp_print_info("%s %s,%d: Add rest data_length size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, data_length);
                                add_data_to_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, data_ptr, data_length);
                                data_length = 0;
                            }
                        }
                    }

                    delete[] decrypted_data;
                }
                else
                {
                    lfrp_print_error("%s %s,%d: aes decrypt error\n", get_current_time_string(), __FUNCTION__, __LINE__);
                }
            }
            delete[] destination_buffer;
        }
        else
        {
            lfrp_print_error("%s %s,%d: new buffer error size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, packet_length);
        }
    }

#else
    add_data_to_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, inline_buffer, result);
#endif

    // 非AES加密的首个包在这里解析
    int parse_result = parse_packet_header(socket_state);
    if (parse_result < 0)
    {
        return parse_result;
    }
    return result;
}

int lfrp_recv(lfrp_socket* socket_state, record_type type_code)
{
    if (socket_state == nullptr)
    {
        return 0;
    }

    //开始recv
    char inline_buffer[lfrp_recv_buffer_size];
    int result = recv(socket_state->sock, inline_buffer, lfrp_recv_buffer_size, 0);
    if (result == socket_error || result == 0)   // 远端断开触发=0
    {
        return result;
    }
    else if (result > 0)
    {
        //record_socket_data(type_code, socket_state->sock, Buffer, result);
        if (add_aes_recv_data(socket_state, inline_buffer, result) < 0)
            return -1;
    }
    return result;
}

int add_tunnel_aes_recv_data(lfrp_socket* socket_state, char* inline_buffer, int result)
{
    socket_state->last_receive_seconds = get_current_seconds();
    lfrp_print_info("%s Svr %s,%d: lfrp_recv recv pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
    // 先加数据到编码缓存
    add_data_to_socket_buffer(socket_state->inline_encrypted_buffer, socket_state->encrypted_buffer_ptr, socket_state->encrypted_buffered_length, socket_state->encrypted_buffer_capacity, inline_buffer, result);
    if (socket_state->encrypted_buffered_length >= lfrp_aes_block_size)
    { // 有足够的解码数据了
        aes_cipher cipher;
        int decrypted_length = 0;
        char* decrypted_header = (char*)cipher.decrypt(get_socket_encrypted_buffer(socket_state), lfrp_aes_block_size, decrypted_length);
        int type_code = packet_type_unknown;
        int packet_length = 0;

        // Parse AES package header
        int parse_result = parse_packet_header(decrypted_header, decrypted_length, type_code, packet_length);
        if (parse_result < 0)
        {
            // 如果是非法包，长度不够到这里10s还没收到认证包会断开，长度足够进入这个逻辑需要跳出
            lfrp_print_error("%s %s,%d: receive illegal Pack size %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
            return parse_result;
        }

        int encrypted_buffered_length = ((packet_length + lfrp_aes_block_size - 1) / lfrp_aes_block_size) * lfrp_aes_block_size;
        int padding_length = encrypted_buffered_length - packet_length;
        if (socket_state->encrypted_buffered_length >= encrypted_buffered_length)
        { // 包接收完全了
            if (type_code == packet_type_auth_server || type_code == packet_type_auth_visitor)
            { // 认证包
                char buf[lfrp_aes_block_size];
                remove_data_from_socket_buffer(socket_state->inline_encrypted_buffer, socket_state->encrypted_buffer_ptr, socket_state->encrypted_buffered_length, socket_state->encrypted_buffer_capacity, buf, encrypted_buffered_length);

                if (packet_length <= decrypted_length)
                { // 包已经解码完全了
                    add_data_to_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, decrypted_header, packet_length);
                    parse_packet_header(socket_state);
                }
                else
                { // 认证包目前16字节，不会超过
                    lfrp_print_error("%s %s,%d: Auth Pack Size %d is bigger than decode len %d\n", get_current_time_string(), __FUNCTION__, __LINE__, packet_length, decrypted_length);
                }
            }
            else if (type_code == packet_type_heartbeat)
            {// 心跳包丢弃
                char buf[lfrp_aes_block_size];
                remove_data_from_socket_buffer(socket_state->inline_encrypted_buffer, socket_state->encrypted_buffer_ptr, socket_state->encrypted_buffered_length, socket_state->encrypted_buffer_capacity, buf, encrypted_buffered_length);
                if (packet_length > decrypted_length)
                { // 心跳包目前12字节，不会超过16字节
                    lfrp_print_error("%s %s,%d: HeartBeat Pack Size %d is bigger than decode len %d\n", get_current_time_string(), __FUNCTION__, __LINE__, packet_length, decrypted_length);
                }
            }
        }
    }

    // 非AES加密的首个包在这里解析
    int parse_result = parse_packet_header(socket_state);
    if (parse_result < 0)
    {
        return parse_result;
    }
    return result;
}

// 通道接收AES数据转发
int lfrp_tunnel_aes_recv(lfrp_socket* socket_state, record_type type_code)
{
    if (socket_state == nullptr)
    {
        return 0;
    }

    //开始recv
    char inline_buffer[lfrp_recv_buffer_size];
    int result = recv(socket_state->sock, inline_buffer, lfrp_recv_buffer_size, 0);
    if (result == socket_error || result == 0)   // 远端断开触发=0
    {
        return result;
    }
    else if (result > 0)
    {
        if (add_tunnel_aes_recv_data(socket_state, inline_buffer, result) < 0)
            return -1;
    }
    return result;
}

void fetch_one_packet(lfrp_socket* socket_state, char* destination_buffer)
{
    if (remove_data_from_socket_buffer(socket_state->inline_buffer, socket_state->buffer_ptr, socket_state->buffered_length, socket_state->buffer_capacity, destination_buffer, socket_state->packet_length))
    {
        socket_state->type_code = packet_type_unknown;

        // 取走包要看下一个包内容，用于粘包时业务连续处理
        parse_packet_header(socket_state);
    }
}

bool move_send_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket)
{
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
            //pair.visitor_side->Op = lfrp_op_write;
            send_to_destination = true;

            int type_code, payload_packet_length, socket_id, sequence;
            get_info_from_buffer(buf, type_code, payload_packet_length, socket_id, sequence);
            lfrp_print_info("%s %s,%d: socketID %d trans pack from sockID %d to sockID %d type %d size %d seq %d\n", get_current_time_string(), __FUNCTION__, __LINE__, \
                socket_id, source_socket->sock, destination_socket->sock, type_code, payload_packet_length, sequence);

            // 如果源有多个数据包，一次转过去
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
            { // 中间如果有心跳包，取掉包进下一个循环
                drop_one_packet(source_socket);
                parse_packet_header(source_socket);
                move_send_packet(source_socket, destination_socket);
            }
        }
    }
    return send_to_destination;
}

bool move_send_aes_packet(lfrp_socket* source_socket, lfrp_socket* destination_socket)
{
    bool send_to_destination = false;
    // 如果源有多个数据包，一次转过去
    while (source_socket->encrypted_buffered_length >= lfrp_aes_block_size)
    { // 有足够的解码数据了
        aes_cipher cipher;
        int decrypted_length = 0;
        char* decrypted_header = (char*)cipher.decrypt(get_socket_encrypted_buffer(source_socket), lfrp_aes_block_size, decrypted_length);
        int type_code = packet_type_unknown;
        int packet_length = 0;

        // Parse AES package header
        int parse_result = parse_packet_header(decrypted_header, decrypted_length, type_code, packet_length);
        if (parse_result < 0)
        {
            // 如果是非法包，长度不够到这里10s还没收到认证包会断开，长度足够进入这个逻辑需要跳出
            lfrp_print_error("%s %s,%d: receive illegal Pack size ret %d\n", get_current_time_string(), __FUNCTION__, __LINE__, parse_result);
            return parse_result;
        }

        int encrypted_buffered_length = ((packet_length + lfrp_aes_block_size - 1) / lfrp_aes_block_size) * lfrp_aes_block_size;
        int padding_length = encrypted_buffered_length - packet_length;
        if (source_socket->encrypted_buffered_length >= encrypted_buffered_length)
        { // 包接收完全了
            send_buffer buf;
            buf.byte_length = encrypted_buffered_length;
            buf.buffer_ptr = new char[encrypted_buffered_length];
            remove_data_from_socket_buffer(source_socket->inline_encrypted_buffer, source_socket->encrypted_buffer_ptr, source_socket->encrypted_buffered_length, source_socket->encrypted_buffer_capacity, buf.buffer_ptr, encrypted_buffered_length);
            if (type_code == packet_type_heartbeat)
            { // 心跳包丢弃
                delete[] buf.buffer_ptr;
            }
            else
            {
                destination_socket->send_queue.push_back(buf);
                send_to_destination = true;
            }
        }
        else
        {
            break; //还未接收完成，这个AES头白解了，不过一般接收不完是大包，一个AES块白解还好
        }
    }

    return send_to_destination;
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
    { // 不用new节约性能
        char buffer[lfrp_recv_buffer_size + lfrp_pack_size_header_max];
        fetch_one_packet(socket_state, buffer);
    }
}

int get_last_packet_length_info(lfrp_socket* socket_state, int& buffered_length, int& packet_length)
{
    char* buffer_ptr = get_socket_buffer(socket_state);
    buffered_length = socket_state->buffered_length;
    packet_length = socket_state->packet_length;
    if (buffer_ptr)
    {
        while (buffered_length > packet_length)
        {
            buffered_length -= packet_length;
            buffer_ptr += packet_length;
            int* data_ptr = (int*)buffer_ptr;
            // 海外云有丢包现象，导致解析到下面的包，需要断开
            if (data_ptr[0] != lfrp_magic_number || (data_ptr[1] < packet_type_auth_server || data_ptr[1] > packet_type_unknown) || data_ptr[2] < 0)
            {
                return -1;
            }
            packet_length = data_ptr[2];    // 这个函数这里肯定有足够的头了，直接取
        }
    }
    return 0;
}
