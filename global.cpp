// global.cpp 
//

#include <iostream>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <vector>
#include "global.h"
#include "aes.h"
#include "global_epoll.h"
#ifndef _WIN32
#include<sys/time.h>
#include <stdarg.h>
int get_last_socket_error() { return errno; }
#endif

#ifdef _WIN32
#pragma comment(lib,"ws2_32.lib")
#endif

lfrp_socket::lfrp_socket()
{
    init_member();
}

lfrp_socket::~lfrp_socket()
{
    clear_buffer();
}

void lfrp_socket::init_member()
{
    sock = invalid_socket;
    event_flags = 0;
    packet_magic = lfrp_magic_number;
    type_code = packet_type_unknown;
    packet_length = 0;
    service_number = -1;
    socket_id = invalid_socket;
    packet_sequence = 0;
    accepted_at_seconds = 0;
    last_receive_seconds = 0;

    buffered_length = 0;
    buffer_ptr = nullptr;
    buffer_capacity = 0;
    memset(inline_buffer, 0, lfrp_elem_buffer_size);

    // 除了析构，只有Tun会clear_buffer，没必要清除时间
    //created_at_seconds = get_current_milliseconds();

#ifdef lfrp_use_aes
    encrypted_buffer_ptr = nullptr;
    encrypted_buffer_capacity = 0;
    encrypted_buffered_length = 0;
    memset(inline_encrypted_buffer, 0, lfrp_elem_buffer_size);
#endif
}

void lfrp_socket::clear_buffer()
{
    if (buffer_ptr)
    {
        delete[] buffer_ptr;
        buffer_ptr = nullptr;
        buffer_capacity = 0;
    }

#ifdef lfrp_use_aes
    if (encrypted_buffer_ptr)
    {
        delete[] encrypted_buffer_ptr;
        encrypted_buffer_ptr = nullptr;
        encrypted_buffer_capacity = 0;
    }
    encrypted_buffered_length = 0;
    memset(inline_encrypted_buffer, 0, lfrp_elem_buffer_size);
#endif

    event_flags = 0;
    type_code = packet_type_unknown;
    buffered_length = 0;
    packet_length = 0;
    //service_number = -1;
    socket_id = invalid_socket;
    packet_sequence = 0;
    memset(inline_buffer, 0, lfrp_elem_buffer_size);

    created_at_seconds = 0;

    for (int i = 0; i < send_queue.size(); i++)
    {
        send_buffer& buf = send_queue[i];
        if (buf.buffer_ptr)
        {
            delete[] buf.buffer_ptr;
        }
    }
    send_queue.clear();
}

void lfrp_set_fds(lfrp_socket* socket_state, fd_set& read_fd_set, fd_set& write_fd_set)
{
    if (socket_state != nullptr)
    {
        //对需要send的客户端连接select
        if (socket_state->event_flags == lfrp_op_write)
        {
            FD_SET(socket_state->sock, &write_fd_set);
        }
        //对所有的客户端连接select
        FD_SET(socket_state->sock, &read_fd_set);
    }
}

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

void close_lfrp_socket(lfrp_socket* socket_state)
{
    if (socket_state == nullptr)
        return;
    lfrp_print_info("%s %s,%d: close socketID %d\n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);

#ifdef lfrp_use_epoll
    epoll_delete_event(epoll_fd, socket_state->sock, lfrp_default_epoll_stat);
    set_service_number(socket_state->sock, -1);
    remove_sock_from_instance_map(socket_state->sock);

    // todo, 关闭socket前需要清楚worker线程的待做buf，否则复用socket句柄会变成另外的消息，会触发误读写失败？
    // 最主要问题是运行错线程导致锁失败，目前是靠事件处理前再判断一次线程是否正确，这个无法从逻辑上保证，可能检测后再加入其他线程了
    add_delay_close(socket_state->sock);   // 延迟关闭，避免太早复用事件错乱
#else
    if (socket_state->sock != invalid_socket)
    {
#ifdef _WIN32
        closesocket(socket_state->sock);
#else
        close(socket_state->sock);
#endif
    }
#endif

    socket_state->clear_buffer();
    socket_state->sock = invalid_socket;
}

sequence_map map_seq;
int get_next_sequence(sequence_kind type_code, int socket_id)
{
    // 无效连接或者刚开始连接Seq都为0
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
    sequence_map::iterator iter = map_seq.find(socket_id);
    if (iter != map_seq.end())
    {
        map_seq.erase(iter);
    }
}

void get_info_from_buffer(packet_buffer& buf, int& type_code, int& byte_length, int& socket_id, int& sequence)
{
    type_code = packet_type_unknown;
    socket_id = invalid_socket;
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

int check_connected(socket_handle& connecting_socket)
{
#ifdef _WIN32
    unsigned long mode = 0;
    int operation_result = ioctlsocket(connecting_socket, FIONBIO, &mode);
#else
    int operation_result = fcntl(connecting_socket, F_SETFL, (fcntl(connecting_socket, F_GETFL, 0) & ~O_NONBLOCK));
#endif
    if (operation_result != socket_no_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d ioctlsocket error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, operation_result);
    }

    timeval timeval = { 0 };
    timeval.tv_sec = 0;
    timeval.tv_usec = 3 * 1000 * 1000;

    fd_set write_fds, error_fds;
    FD_ZERO(&write_fds);
    FD_ZERO(&error_fds);
    FD_SET(connecting_socket, &write_fds);
    FD_SET(connecting_socket, &error_fds);

    select(connecting_socket + 1, NULL, &write_fds, &error_fds, &timeval);
    if (FD_ISSET(connecting_socket, &write_fds))
    {
        return 0;
    }
    else
    {
#ifdef _WIN32
        closesocket(connecting_socket);
#else
        close(connecting_socket);
#endif
        connecting_socket = invalid_socket;
        return -3;
    }
}

int pre_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    //创建套接字
    connecting_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connecting_socket == invalid_socket)
    {
        return -2;
    }

#ifdef _WIN32
    int socket_timeout = 2 * 1000;			//设置发送超时2秒
    if (::setsockopt(connecting_socket, SOL_SOCKET, SO_SNDTIMEO, (char*)&socket_timeout, sizeof(socket_timeout)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt SendTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, socket_timeout);
    }

    socket_timeout = 2 * 1000;			//设置接收超时2秒
    if (::setsockopt(connecting_socket, SOL_SOCKET, SO_RCVTIMEO, (char*)&socket_timeout, sizeof(socket_timeout)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt RecvTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, socket_timeout);
    }
#else
    timeval timeval_send_recv = { 3, 0 };
    if (::setsockopt(connecting_socket, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeval_send_recv, sizeof(timeval_send_recv)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt SendTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, 3);
    }
    if (::setsockopt(connecting_socket, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeval_send_recv, sizeof(timeval_send_recv)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt RecvTimeout %d error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, 3);
    }
#endif

    // 设置TCP的NoDelay，避免小包延迟
    int enable = 1;
    if (setsockopt(connecting_socket, IPPROTO_TCP, TCP_NODELAY, (char*)&enable, sizeof(enable)) == socket_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d setopt TCP_NODELAY error\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port);
    }

    return 0;
}
int process_connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    sockaddr_in addr_srv;
#ifdef _WIN32
    addr_srv.sin_addr.S_un.S_addr = inet_addr(ip_address);
#else
    addr_srv.sin_addr.s_addr = inet_addr(ip_address);
#endif
    addr_srv.sin_family = AF_INET;
    addr_srv.sin_port = htons(port);

    /* 非阻塞式连接 */
#ifdef _WIN32
    unsigned long mode = 1;
    int operation_result = ioctlsocket(connecting_socket, FIONBIO, &mode);
#else
    int flags;
    flags = fcntl(connecting_socket, F_GETFL, NULL);
    int operation_result = fcntl(connecting_socket, F_SETFL, flags | O_NONBLOCK);
#endif
    if (operation_result != socket_no_error)
    {
        lfrp_print_error("%s %s,%d: connect socket %s:%d ioctlsocket error %d\n", get_current_time_string(), __FUNCTION__, __LINE__, ip_address, port, operation_result);
    }

    int conn_ret = connect(connecting_socket, (sockaddr*)&addr_srv, sizeof(sockaddr));
    return conn_ret;
}

int connect_socket(socket_handle& connecting_socket, const char* ip_address, int port)
{
    if (pre_connect_socket(connecting_socket, ip_address, port) < 0)
    {
        return 0;
    }
    
    int conn_ret = process_connect_socket(connecting_socket, ip_address, port);
#ifdef lfrp_use_epoll
    return conn_ret;
#else
    return check_connected(connecting_socket);
#endif
}

int init_socket()
{
#ifdef _WIN32
    int startup_result = 0;
    WSADATA wsa_data;
    if (0 != (startup_result = WSAStartup(MAKEWORD(2, 2), &wsa_data)))
    {
        WSASetLastError(startup_result); //WSAStartup不会自动设置错误代码
        lfrp_print_socket_error("WSAStartup()");
        return -1;
    }
#elif defined(lfrp_use_epoll)
    // 初始化epoll相关
    epoll_init();
#endif

    return 0;
}

int listen_socket(socket_handle& listening_socket, const char* ip_address, int port)
{
    struct sockaddr_in client_service;
    listening_socket = invalid_socket;
    int result = 0;

    client_service.sin_family = AF_INET;
    //client_service.sin_addr.s_addr = inet_addr(ip_address);
    client_service.sin_addr.s_addr = htonl(INADDR_ANY);  // 通道服务不限制
    client_service.sin_port = htons(port);
    if (invalid_socket ==
        (listening_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP))
        )
    {
        lfrp_print_socket_error("socket()");
        return -1;
    }

    // 端口释放后立即就可以被再次使用。
    int opt = 1;
    setsockopt(listening_socket, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

#ifdef _WIN32
    u_long type = 1;
    ioctlsocket(listening_socket, FIONBIO, &type);
#else
    fcntl(listening_socket, F_SETFL, O_NONBLOCK);
#endif
    if (socket_error == bind(listening_socket,
        (sockaddr*)&client_service,
        sizeof(client_service)
    ))
    {
        lfrp_print_socket_error("bind()");
#ifdef _WIN32
        closesocket(listening_socket);
#else
        close(listening_socket);
#endif
        return -1;
    }
    if (socket_error == listen(listening_socket, lfrp_default_backlog))
    {
        lfrp_print_socket_error("listen()");
#ifdef _WIN32
        closesocket(listening_socket);
#else
        close(listening_socket);
#endif
        return -1;
    }
    printf("%s [Server]监听 %s:%d\n", get_current_time_string(), ip_address, port);

    return 0;
}

bool is_retryable_send_error(int error_code)
{
#ifdef _WIN32
    return (error_code == WSAEWOULDBLOCK);
#else
    return (error_code == EAGAIN || error_code == EWOULDBLOCK || error_code == EINTR);
#endif
}

void delete_buffer_items(send_buffers& buffers, int index)
{
    send_buffers tmp_buf;
    for (size_t i = index; i < buffers.size(); i++)
    {
        tmp_buf.push_back(buffers[i]);
    }
    buffers = tmp_buf;
}

uint64_t get_current_milliseconds()
{
#ifdef _WIN32
    return (uint64_t)GetTickCount();
#else
    struct timeval tm;
    float time_used;
    gettimeofday(&tm, NULL);
    return (uint64_t)tm.tv_sec * 1000 + tm.tv_usec / 1000;
#endif
}

unsigned int get_current_seconds()
{
#ifdef _WIN32
    return (unsigned int)GetTickCount() / 1000;
#else
    struct timeval tm;
    float time_used;
    gettimeofday(&tm, NULL);
    return tm.tv_sec;
#endif
}

// 此函数务必单线程使用，里面使用了静态变量
const char* get_current_time_string()
{
    // 获取当前系统时间
    time_t current_time = time(nullptr);

    // 将时间转换为本地时间
    tm* local_time = localtime(&current_time);

    // 使用 std::strftime 函数将时间格式化为字符串
    static char time_string[100];
    strftime(time_string, sizeof(time_string), "%Y-%m-%d %H:%M:%S", local_time);

    return time_string;
}

FILE* log_file = nullptr;
std::mutex mtx_log_file;
void init_log(const char* file)
{
    log_file = fopen(file, "wa+");
}

void print_to_file(const char* format, ...)
{
    if (log_file)
    {
#define lfrp_log_buffer_size 10 * 1024
        char ay[lfrp_log_buffer_size] = { 0 };
        va_list va;
        va_start(va, format);
        vsnprintf(ay, lfrp_log_buffer_size, format, va);
        //vsprintf(ay, format, va);
        //vsprintf(format, va);
        va_end(va);
        int byte_length = strlen(ay);
        std::unique_lock<std::mutex> lock(mtx_log_file);
        fwrite(ay, sizeof(char), byte_length, log_file);
        fflush(log_file);
    }
}

static std::string record_section;
static std::string record_file_prefix;
void init_section(const char* section)
{
    if (section)
    {
        record_section = section;
    }
}

// 
void record_socket_data(record_type type_code, int socket_number, char* data_ptr, int byte_length)
{
#ifndef lfrp_record_socket_data
    return;
#endif

    std::string record_file_name = "./" + record_section;
    //record_file_name += type_code == 0 ? "_recv_" : "_send_";
    switch (type_code)
    {
    case record_type_tun_recv:
        record_file_name += "_tun_recv_";
        break;
    case record_type_tun_send:
        record_file_name += "_tun_send_";
        break;
    case record_type_bus_recv:
        record_file_name += "_bus_recv_";
        break;
    case record_type_bus_send:
        record_file_name += "_bus_send_";
        break;
    case record_type_stun_recv:
        record_file_name += "_server_tunnel_recv_";
        break;
    case record_type_stun_send:
        record_file_name += "_server_tunnel_send_";
        break;
    case record_type_ctun_recv:
        record_file_name += "_client_tunnel_recv_";
        break;
    case record_type_ctun_send:
        record_file_name += "_client_tunnel_send_";
        break;
    case record_type_unknown:
        return;
        break;
    default:
        break;
    }
    
    char buffer[256] = { 0 };
    sprintf(buffer, "%d", socket_number);
    record_file_name += buffer;
    FILE* log_file = fopen(record_file_name.c_str(), "a+");
    fwrite(data_ptr, sizeof(char), byte_length, log_file);
    fflush(log_file);
    fclose(log_file);
}

std::vector<std::string> split_string(const std::string& str, char delim)
{
    std::size_t previous = 0;
    std::size_t current = str.find(delim);
    std::vector<std::string> elems;
    while (current != std::string::npos) {
        if (current > previous) {
            elems.push_back(str.substr(previous, current - previous));
        }
        previous = current + 1;
        current = str.find(delim, previous);
    }
    if (previous != str.size()) {
        elems.push_back(str.substr(previous));
    }
    return elems;
}

std::vector<int> strings_to_integers(std::vector<std::string>& strings)
{
    std::vector<int> integers;
    for (int i = 0; i < strings.size(); i++)
    {
        integers.push_back(atoi(strings[i].c_str()));
    }
    return integers;
}
