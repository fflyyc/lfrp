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
     * Encrypt the input.
     * @param in Plaintext input.
     * @param input_length Number of input bytes.
     * @param output_length Number of encrypted output bytes.
     * @param fill Use zero padding for a partial 16-byte block when true. Use XOR for the remaining bytes when false.
     * @return Encrypted data.
     */
    void* encrypt(void* in, int input_length, int& output_length, bool fill = false);

    /**
     * Decrypt the input.
     * @param in Ciphertext input.
     * @param input_length Number of input bytes.
     * @param output_length Number of decrypted output bytes.
     * @return Decrypted data.
     */
    void* decrypt(void* in, int input_length, int& output_length);

private:
    /**
     * Expand a 128-bit key into the round keys in w[11][4][4].
     * @param key 16-byte key.
     */
    static void key_expansion(const char* key);

    /**
     * Encrypt or decrypt with XOR.
     * @param in Input data.
     * @param len Number of input bytes.
     */
    void apply_xor(unsigned char* in, int len);

    /**
     * Encrypt a 16-byte block.
     * @param data Block to encrypt.
     */
    void encrypt(unsigned char* data);

    /**
     * Decrypt a 16-byte block.
     * @param data Block to decrypt.
     */
    void decrypt(unsigned char* data);

    /**
     * Apply the S-box substitution.
     * @param state State to transform.
     */
    void sub_bytes(unsigned char state[][4]);

    /**
     * Shift the rows.
     * @param state State to transform.
     */
    void shift_rows(unsigned char state[][4]);

    /**
     * Mix the columns.
     * @param state State to transform.
     */
    void mix_columns(unsigned char state[][4]);

    /**
     * XOR the state with a round key.
     * @param state State to transform.
     */
    void add_round_key(unsigned char state[][4], unsigned char k[][4]);

    /**
     * Apply the inverse S-box substitution.
     * @param state State to transform.
     */
    void inv_sub_bytes(unsigned char state[][4]);

    /**
     * Reverse the row shifts.
     * @param state State to transform.
     */
    void inv_shift_rows(unsigned char state[][4]);

    /**
     * Reverse the column mixing.
     * @param state State to transform.
     */
    void inv_mix_columns(unsigned char state[][4]);

private:
    // The program uses one shared key schedule, so initialize it once.
    static char key_storage[128];
    // S-box substitution table.
    static unsigned char s_box[256];
    // Inverse S-box substitution table.
    static unsigned char inverse_s_box[256];
    // Expanded round keys.
    static unsigned char round_keys[11][4][4];
};
 
#endif