#ifndef lfrp_aes_h
#define lfrp_aes_h
 
#pragma once

#define lfrp_aes_block_size  16

class aes_cipher
{
public:
    aes_cipher();
    virtual ~aes_cipher();

    static void initialize_global_key(const char* key);

    /**
     * 加密
     * @param in 输入加密数据
     * @param input_length 输入加密数据长度
     * @param output_length 输出加密后数据长度
     * @param fill 如果不是16的整数倍，是否用0值补全。 true:用0值补全, false:用xor加密多余的数据
     * @return 返回加密后数据
     */
    void* encrypt(void* in, int input_length, int& output_length, bool fill = false);

    /**
     * 解密
     * @param in 输入解密数据
     * @param input_length 输入解密数据长度
     * @param output_length 输出解密后数据长度
     * @return 返回解密后数据
     */
    void* decrypt(void* in, int input_length, int& output_length);

private:
    /**
     * 密钥扩展函数 - 对128位密钥进行扩展得到 w[11][4][4]
     * @param key 16位密钥
     */
    static void key_expansion(const char* key);

    /**
     * 异或加解密
     * @param in 加解密输入数据
     * @param len 加解密输入数据长度
     */
    void apply_xor(unsigned char* in, int len);

    /**
     * 加密，传入的数组大小必须是16字节
     * @param data 加密数据
     */
    void encrypt(unsigned char* data);

    /**
     * 解密，传入的数组也必须是16字节
     * @param data 解密数据
     */
    void decrypt(unsigned char* data);

    /**
     * S 盒变换
     * @param state 变换数据
     */
    void sub_bytes(unsigned char state[][4]);

    /**
     * 行变换
     * @param state 变换数据
     */
    void shift_rows(unsigned char state[][4]);

    /**
     * 列变换
     * @param state 变换数据
     */
    void mix_columns(unsigned char state[][4]);

    /**
     * 与扩展密钥的异或
     * @param state 变换数据
     */
    void add_round_key(unsigned char state[][4], unsigned char k[][4]);

    /**
     * 逆 S 盒变换
     * @param state 变换数据
     */
    void inv_sub_bytes(unsigned char state[][4]);

    /**
     * 逆行变换
     * @param state 变换数据
     */
    void inv_shift_rows(unsigned char state[][4]);

    /**
     * 逆列变换
     * @param state 变换数据
     */
    void inv_mix_columns(unsigned char state[][4]);

private:
    // 本程序全局只用一个密钥，不用每次做初始化
    static char key_storage[128];
    // S 盒变换
    static unsigned char s_box[256];
    // 逆 S 盒变换
    static unsigned char inverse_s_box[256];
    // 密钥
    static unsigned char round_keys[11][4][4];
};
 
#endif