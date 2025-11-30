#include <sodium.h>
#include <fstream>
#include <vector>
#include <sys/stat.h>
#include <sys/types.h>
#include <cstring>
#include <cstddef>

// Helper functions are defined in main.cpp to avoid redefinition

/**
 * @brief This function is used to create the key file for the first run.
 * @return 0 if successful, -1 if error caused by file permissions, -2 if error caused by other reasons
 */
int first_run() {
    string master_password = getSecret("Please enter your master password (30 characters max): ");
    
    // Check length first
    if(master_password.length() < 10 || master_password.length() > 30) {
        clear();
        printw("Password must be 10-30 characters long!\n");
        return first_run();
    }
    
    // Check for uppercase letter
    if(!regex_search(master_password, regex(".*[A-Z].*"))) {
        clear();
        printw("Password must contain at least one uppercase letter!\n");
        return first_run();
    }
    
    // Check for special character
    if(!regex_search(master_password, regex(".*[^A-Za-z0-9].*"))) {
        clear();
        printw("Password must contain at least one special character!\n");
        return first_run();
    }
    string master_password_try_2 = getSecret("Confirm your password: ");
    if(master_password != master_password_try_2) {
        clear();
        printw("Passwords do not match!\n");
        return first_run();
    }

    // Initialize libsodium
    if (sodium_init() < 0) {
        clear();
        printw("Failed to initialize libsodium\n");
        return -2;
    }

    // Ensure res/ directory exists
    struct stat info;
    if (stat("res", &info) != 0) {
        if (mkdir("res", 0700) != 0) {
            clear();
            printw("Failed to create res/ directory\n");
            return -1;
        }
    }

    // Generate random master_key (32 bytes = 256 bits)
    const size_t MASTER_KEY_LEN = 32;
    vector<unsigned char> master_key(MASTER_KEY_LEN);
    randombytes_buf(master_key.data(), master_key.size());

    // Generate random salt
    const size_t SALT_LEN = crypto_pwhash_SALTBYTES;
    vector<unsigned char> salt(SALT_LEN);
    randombytes_buf(salt.data(), salt.size());

    // Derive encryption key from master_password + salt using Argon2
    const size_t ENCRYPTION_KEY_LEN = crypto_secretbox_KEYBYTES; // 32 bytes
    vector<unsigned char> encryption_key(ENCRYPTION_KEY_LEN);
    unsigned long long opslimit = crypto_pwhash_OPSLIMIT_MODERATE;
    size_t memlimit = crypto_pwhash_MEMLIMIT_MODERATE;

    if (crypto_pwhash(
            encryption_key.data(), encryption_key.size(),
            master_password.data(), master_password.size(),
            salt.data(),
            opslimit, memlimit,
            crypto_pwhash_ALG_DEFAULT
        ) != 0) {
        clear();
        printw("Failed to derive encryption key (out of memory?)\n");
        return -2;
    }

    // Generate nonce for encryption
    const size_t NONCE_LEN = crypto_secretbox_NONCEBYTES; // 24 bytes
    vector<unsigned char> nonce(NONCE_LEN);
    randombytes_buf(nonce.data(), nonce.size());

    // Encrypt master_key using crypto_secretbox
    const size_t CIPHERTEXT_LEN = crypto_secretbox_MACBYTES + MASTER_KEY_LEN;
    vector<unsigned char> encrypted_master_key(CIPHERTEXT_LEN);
    
    if (crypto_secretbox_easy(
            encrypted_master_key.data(),
            master_key.data(), master_key.size(),
            nonce.data(),
            encryption_key.data()
        ) != 0) {
        clear();
        printw("Failed to encrypt master key\n");
        return -2;
    }

    // Store salt in res/salt
    ofstream salt_file("res/salt", ios::binary);
    if (!salt_file) {
        clear();
        printw("Failed to open res/salt for writing\n");
        return -1;
    }
    salt_file.write(byte_cast(salt.data()), salt.size());
    salt_file.close();
    if (!salt_file.good()) {
        clear();
        printw("Failed to write salt to res/salt\n");
        return -1;
    }

    // Store nonce + encrypted master_key in res/master_key
    ofstream master_key_file("res/master_key", ios::binary);
    if (!master_key_file) {
        clear();
        printw("Failed to open res/master_key for writing\n");
        return -1;
    }
    // Write nonce first, then encrypted data
    master_key_file.write(byte_cast(nonce.data()), nonce.size());
    master_key_file.write(byte_cast(encrypted_master_key.data()), encrypted_master_key.size());
    master_key_file.close();
    if (!master_key_file.good()) {
        clear();
        printw("Failed to write encrypted master key to res/master_key\n");
        return -1;
    }

    // Clear sensitive data from memory
    sodium_memzero(master_key.data(), master_key.size());
    sodium_memzero(encryption_key.data(), encryption_key.size());
    // Note: strings will be cleared when they go out of scope

    return 0;
}