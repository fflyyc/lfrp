// echo_client.cpp : 此文件包含 "main" 函数。程序执行将在此处开始并结束。
//

#include <iostream>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#ifdef _WIN32
#include <winsock2.h>

using socket_handle = SOCKET;
constexpr socket_handle invalid_socket = INVALID_SOCKET;
constexpr int socket_error = SOCKET_ERROR;
inline int get_last_socket_error() { return WSAGetLastError(); }
#define lfrp_sleep Sleep
#pragma comment(lib,"ws2_32.lib")
#elif 1/*defined(lfrp_use_epoll)*/
#include "../global.h"
#include "../global_epoll.h"
#undef lfrp_buffer_size
#else
#include <sys/types.h>      
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>

using socket_handle = int;
constexpr int socket_error = -1;
constexpr socket_handle invalid_socket = static_cast<socket_handle>(-1);

static int get_last_socket_error() { return errno; }
#define lfrp_sleep   sleep
#define max(a,b)            (((a) > (b)) ? (a) : (b))
#define nullptr     0
#endif

std::string ip = "127.0.0.1";
int port = 12345;

static socket_handle client_socket;
#define lfrp_client_count 1
static socket_handle echo_server_socket, echo_server_client_sockets[lfrp_client_count];
struct sockaddr_in echo_server_client_addresses[lfrp_client_count];

#define lfrp_max_send_size   512
#define lfrp_buffer_size     lfrp_max_send_size+1

#define lfrp_user_error -1

#ifdef _WIN32
#define lfrp_send_flags     0
#else
#define lfrp_send_flags     MSG_NOSIGNAL
#endif

int tcp_client_init(const char* ip, int remote_port)
{
    struct sockaddr_in ser; //服务器端地址
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
    {
        printf("Failed to load Winsock.\n"); //Winsock 初始化错误
        return -1;
    }
#endif
    ser.sin_family = AF_INET;                        //初始化服务器地址信息
    ser.sin_port = htons(remote_port);                     //端口转换为网络字节序
    ser.sin_addr.s_addr = inet_addr(ip); //IP 地址转换为网络字节序
    client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);       //创建客户端流式套接字
    if (client_socket == invalid_socket)
    {
        printf("socket() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    //请求与服务器端建立 TCP 连接
    if (connect(client_socket, (struct sockaddr*)&ser, sizeof(ser)) == invalid_socket)
    {
        printf("connect() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    printf("connect ok\n");

    return 0;
}

int tcp_client_send(unsigned char* message_buffer, int len)
{
    int result = send(client_socket, (const char*)message_buffer, len, lfrp_send_flags);
    if (result <= 0)
    {
        printf("send Failed: %d\n", get_last_socket_error());
    }
    return 0;
}

int tcp_client_recv(unsigned char* message_buffer, int* len)
{
    int result_length; //从服务器端接收的数据长度

    result_length = recv(client_socket, (char*)message_buffer, lfrp_max_send_size, 0); //从服务器端接收数据
    if (result_length == 0)
        return -1;
    else if (result_length == socket_error)
    {
        printf("recv() Failed: %d\n", get_last_socket_error());
        return -1;
    }
    //else
    //    printf("recv() data from server: %s\n", message_buffer); // 输出接收数据
    *len = result_length;

    return result_length;
}

int close_tcp_client()
{
#ifdef _WIN32
    closesocket(client_socket); //关闭 socket
    WSACleanup();
#else
    close(client_socket); //关闭 socket
#endif
    
    return 0;
}


int tcp_client_test()
{
    unsigned char message_buffer[lfrp_buffer_size] = { 0 };
    int received_length;

    tcp_client_init(ip.c_str(), port);
    int count = 10;
    srand((unsigned int)time(0));
    while (count > 0)
    {
        std::string str = "test";
        int message_size = rand() % lfrp_max_send_size;
        for (size_t i = 0; i < message_size; i++)
        {
            //char c = (rand() % 26) + 'a';
            char c = (i % 26) + 'a';
            str += c;
        }
        
        printf("send:%s\n", str.c_str());
        tcp_client_send((unsigned char*)str.c_str(), str.length());
        memset(message_buffer, 0, lfrp_buffer_size);
        received_length = tcp_client_recv(message_buffer, &received_length);
        if (received_length > 0)
        {
            if (str.compare((char*)message_buffer) != 0)
            {
                printf("find error\n\n");
            }
            printf("rcv:%s\n", message_buffer);
        }
            

        lfrp_sleep(1);
        count--;
    }
    return 0;
}

#ifdef lfrp_use_epoll
#include<sys/time.h>
#include <atomic>

#define lfrp_test_loop_count  500
std::thread** echo_client_threads = nullptr;
typedef std::map<int, std::string> socket_data_map;
socket_data_map* socket_data_maps = nullptr;
std::atomic<int> correct_count(0);
std::atomic<int> connect_count(0);
std::atomic<int> close_count(0);
struct timeval start_time_value;

// 全局sock对实例的映射字典
std::shared_mutex mtx_echo_sock_to_instance;
std::map<int, lfrp_socket*> map_echo_sock_to_class;
void echo_add_sock_to_instance_map(int sock, lfrp_socket* socket_state)
{
    write_lock lock(mtx_echo_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.find(sock);
    if (iter != map_echo_sock_to_class.end())
    {
        map_echo_sock_to_class.erase(iter);;
    }
    map_echo_sock_to_class.insert(std::make_pair(sock, socket_state));
}

void echo_remove_sock_from_instance_map(int sock)
{
    write_lock lock(mtx_echo_sock_to_instance);
    std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.find(sock);
    if (iter != map_echo_sock_to_class.end())
    {
        map_echo_sock_to_class.erase(iter);;
    }
}

void finish_echo_test()
{
    exit_worker_threads();

    struct timeval end_time_value;
    gettimeofday(&end_time_value, NULL);
    int elapsed_ms = 1000* (end_time_value.tv_sec - start_time_value.tv_sec) + (end_time_value.tv_usec - start_time_value.tv_usec) / 1000;

    int successful_count = correct_count;
    int closed_count = close_count;
    double count_per_second = thread_count * lfrp_test_loop_count / ((double)elapsed_ms / 1000);
    lfrp_print_error("%s %s,%d: test finish take %dms with %d correct in %d test count, TPC %f\n", get_current_time_string(), __FUNCTION__, __LINE__, elapsed_ms, successful_count, closed_count, count_per_second);
#ifdef lfrp_log_to_file
    printf("%s %s,%d: test finish take %dms with %d correct in %d test count, TPC %f\n", get_current_time_string(), __FUNCTION__, __LINE__, elapsed_ms, successful_count, closed_count, count_per_second);
#endif

    // 打印失败内容：比如单机测试echo_server抢不到资源，来不及accept；
    for (size_t i = 0; i < thread_count; i++)
    {
        for (socket_data_map::iterator iter = socket_data_maps[i].begin(); iter != socket_data_maps[i].end(); iter++)
        {
            //if (iter->second.length() == 0)
            {
                lfrp_print_error("%s %s,%d: SocketID %d with data size %d didn't recv data\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->first, iter->second.length());
            }
        }
    }

    for (std::map<int, lfrp_socket*>::iterator iter = map_echo_sock_to_class.begin(); iter != map_echo_sock_to_class.end(); iter++)
    {
        lfrp_print_error("%s %s,%d: SocketID %d didn't close\n", get_current_time_string(), __FUNCTION__, __LINE__, iter->first);
    }

    // todo，完整清理并退出
    exit(0);
}

int echo_client_trans(int index, int sock, lfrp_socket* socket_state)
{
    return 0;
}

int echo_client_close(int index, int sock)
{
    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (!socket_state)
    { // 已经关闭不再尝试发送
        return 0;
    }

    lfrp_print_info("%s %s,%d: thread %d SocketID %d close\n", get_current_time_string(), __FUNCTION__, __LINE__, index, sock);
    //close(sock);
    //add_delay_close(sock);
    close_socket_instance(index, sock);
    echo_remove_sock_from_instance_map(sock);

    close_count++;

    if (close_count == lfrp_test_loop_count * thread_count)
    {
        finish_echo_test();
    }

    return 0;
}

int echo_client_read(int index, int sock, char* buffer_ptr, int count)
{
    socket_data_map::iterator iter = socket_data_maps[index].find(sock);
    if (iter != socket_data_maps[index].end())
    {
        std::string& str = iter->second;
        std::string received_text(buffer_ptr, count);
        if (str.length() > count)
        {
            lfrp_print_error("%s %s,%d: SocketID %d recv part pack\n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
        }
        else if (str.compare(received_text) != 0)
        {
            lfrp_print_error("%s %s,%d: SocketID %d with %d:%s recv error data %d:%s\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str(), received_text.length(), received_text.c_str());
        }
        else
        {
            correct_count++;
            lfrp_print_info("%s %s,%d: OK: SocketID %d recv: %d:%s\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str());
            //str.clear();
        }
        socket_data_maps[index].erase(iter);
    }
    else
    {
        lfrp_print_error("%s %s,%d: cant find SocketID %d \n", get_current_time_string(), __FUNCTION__, __LINE__, sock);
    }

    // 比较完关闭socket
    //fire_close_event(sock);
    echo_client_close(index, sock);     // Fire关闭会导致事件中间再write_fds数据

    return 0;
}

int echo_client_write(int index, int sock)
{
    if (socket_data_maps[index].find(sock) != socket_data_maps[index].end())
    { // 发送过，不再发
        return 0;
    }

    lfrp_socket* socket_state = get_sock_from_instance_map(sock);
    if (!socket_state)
    { // 已经关闭不再尝试发送
        return 0;
    }
    
    char test_buffer[100] = { '0' };
    sprintf(test_buffer, "%d,%d:", index, sock);
    std::string str = test_buffer; // "test";
    int message_size = rand() % lfrp_max_send_size;
    for (size_t i = 0; i < message_size; i++)
    {
        //char c = (rand() % 26) + 'a';
        char c = (i % 26) + 'a';
        str += c;
    }
    socket_data_maps[index].insert(std::make_pair(sock, str));
    int send_offset = 0;
    int result = send(sock, str.c_str() + send_offset, str.length() - send_offset, lfrp_send_flags);
    while ((result > 0 && result < str.length() - send_offset) || (result == socket_error && is_retryable_send_error(get_last_socket_error())))
    {
        if (result > 0 && result < str.length() - send_offset)
        {
            send_offset += result;
        }
        else if (result == socket_error && is_retryable_send_error(get_last_socket_error()))
        { // 堵住就等下一个EPOLLOUT事件，清掉已经发送的数据
            lfrp_print_error("%s %s,%d: send to Tun err size %d wsaerr %d\n", get_current_time_string(), __FUNCTION__, __LINE__, str.length(), get_last_socket_error());
            lfrp_sleep(1);
            //fire_write_event(sock);
        }
        result = send(sock, str.c_str() + send_offset, str.length() - send_offset, lfrp_send_flags);
    }
    if (result == socket_error || result == 0)
    {
        lfrp_print_error("%s %s,%d: SocketID %d disconnect because send err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, result);
    }
    else
    {
        lfrp_print_info("%s %s,%d: SocketID %d send data size %d:%s err %x\n", get_current_time_string(), __FUNCTION__, __LINE__, sock, str.length(), str.c_str(), result);
    }
    return 0;
}

void echo_connect_worker(int index, const char* ip_addr, int port)
{
    for (size_t i = 0; i < lfrp_test_loop_count; i++)
    {
        if (exit_requested)
        {
            return;
        }

        // 等待连接太多需要等一下
        if (connect_count - close_count > 100)
        {
            usleep(1 * 1000);
        }

        int sock = invalid_socket;
        //epoll_connect_socket(epoll_fd, sock, ip_addr, port);
        //fire_trans_event(sock);
        connect_count++;
        lfrp_socket* socket_state = new lfrp_socket;
        if (socket_state)
        {
            if (pre_connect_socket(socket_state->sock, ip_addr, port) != 0)
            {
                socket_state->sock = invalid_socket;
                lfrp_print_error("%s connect() Tun Failed: %d\n", get_current_time_string(), get_last_socket_error());
            }
            else
            {
                lfrp_print_info("%s %s,%d: echo_connect_worker connect SocketID %d \n", get_current_time_string(), __FUNCTION__, __LINE__, socket_state->sock);
                // 先把sock放到全局环境
                sock = socket_state->sock;
                add_sock_to_instance_map(sock, socket_state);    // 添加实例，用于判断sock是否可用
                echo_add_sock_to_instance_map(sock, socket_state);

                // 实际连接
                int result = process_connect_socket(socket_state->sock, ip_addr, port);
                result = epoll_post_connect_socket(epoll_fd, socket_state->sock, ip_addr, port, result);
                if (result < 0)
                {
                    lfrp_print_error("%s %s,%d: epoll_post_connect_socket error: %d\n", get_current_time_string(), __FUNCTION__, __LINE__, result);
                    close_lfrp_socket(socket_state);
                    delete socket_state;
                    sock = invalid_socket;
                }
                else
                {
                    //fire_trans_event(sock);                   // 等待可写后，避免可写先完成，这里发个事件
                }
            }
        }
        else
        {
            lfrp_print_error("%s %s,%d: thread %d index %d new CLfrpSocket error\n", get_current_time_string(), __FUNCTION__, __LINE__, index, i);
        }
    }
}

int echo_client_timer()
{
    common_timer();

    static bool stop_requested = false;
    if (!stop_requested && !exit_requested)
    {
        struct timeval end_time_value;
        gettimeofday(&end_time_value, NULL);
        int elapsed_ms = 1000 * (end_time_value.tv_sec - start_time_value.tv_sec) + (end_time_value.tv_usec - start_time_value.tv_usec) / 1000;
        int end_time = thread_count * lfrp_test_loop_count * 1000 / 2 / 4;
        end_time = end_time > 5 ? end_time / 2 : end_time;
        if (elapsed_ms > 30 * 1000/*end_time*/)  // todo, 超过时间根据机器情况设置
        {
            stop_requested = true;
            finish_echo_test();
        }
    }
    return 0;
}

int main_echo_epoll()
{
    // 初始化socket
    init_socket();

    init_log("./echo_client.txt");

    // 初始化epooll工作线程相关
    set_bus_worker_callbacks(echo_client_read, echo_client_write, echo_client_close, echo_client_trans, nullptr, echo_client_timer);
    init_worker_threads();
    socket_data_maps = new socket_data_map[thread_count];
    echo_client_threads = new std::thread * [thread_count];

    gettimeofday(&start_time_value, NULL);

    for (int i = 0; i < thread_count; i++)
    {
        echo_client_threads[i] = new std::thread(echo_connect_worker, i, ip.c_str(), port);
    }

    socket_handle listening_socket = invalid_socket;
    main_epoll(epoll_fd, listening_socket);
    exit_requested = true;

    return 0;
}
#endif

int main(int argc, char* argv[])
{
    int i = 0;
    for (i = 0; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 && i + 1 <= argc)
        {
            i++;
            ip = argv[i];
        }
        else if (strcmp(argv[i], "-p") == 0 && i + 1 <= argc)
        {
            i++;
            port = atoi(argv[i]);
        }
    }
    
#ifdef lfrp_use_epoll
    main_echo_epoll();
#else
    tcp_client_test();
#endif
    return 0;
}
