#include <curses.h>
#include <string>
#include <sodium.h>
#include <vector>
#include <stdexcept>
#include <fstream>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstddef>
#include <algorithm>

using namespace std;

// Helper functions are defined in main.cpp to avoid redefinition

/**
 * @brief Helper function to safely convert string data to unsigned char for libsodium
 */
const unsigned char* to_unsigned_char(const string& str) {
    return static_cast<const unsigned char*>(static_cast<const void*>(str.data()));
}

/**
 * @brief Prompt user for password with asterisks displayed instead of characters
 * @return The entered password as a string
 */
 string getSecret(const char* prompt = "Enter password: ", bool new_line=true) {
    string password;
    int ch;
    
    // // Initialize curses
    // initscr();
    // noecho();  // Don't echo characters as they are typed
    cbreak();  // Disable line buffering
    keypad(stdscr, TRUE);  // Enable special keys
    
    // Print prompt
    printw("%s", prompt);
    refresh();
    
    // Read password character by character
    while ((ch = getch()) != '\n' && ch != '\r' && ch != KEY_ENTER) {
        if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') {
            // Handle backspace
            if (password.length() > 0) {
                password.pop_back();
                int y, x;
                getyx(stdscr, y, x);
                move(y, x - 1);
                delch();
                refresh();
            }
        } else if (ch >= 32 && ch <= 126) {
            // Printable ASCII characters
            password += ch;
            printw("*");
            refresh();
        }
    }
    
    // Clean up curses
    if (new_line) printw("\n");
    // echo();
    refresh();
    return password;
}

/**
 * @brief Structure to hold encrypted data and nonce
 */
struct EncryptedData {
    vector<unsigned char> nonce;
    vector<unsigned char> ciphertext;
};

/**
 * @brief Encrypt a string using master password
 * @param master_password The master password
 * @param plaintext The string to encrypt
 * @return EncryptedData containing nonce and ciphertext
 * @throws runtime_error if encryption fails or salt file cannot be read
 */
EncryptedData encrypt_string(const string& master_password, const string& plaintext) {
    // Read salt from res/salt
    const size_t SALT_LEN = crypto_pwhash_SALTBYTES;
    vector<unsigned char> salt(SALT_LEN);
    ifstream salt_file("res/salt", ios::binary);
    if (!salt_file) {
        throw runtime_error("Failed to open res/salt");
    }
    salt_file.read(byte_cast(salt.data()), salt.size());
    salt_file.close();
    if (salt_file.gcount() != SALT_LEN) {
        throw runtime_error("Failed to read salt from res/salt (wrong size)");
    }
    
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
        throw runtime_error("Failed to derive encryption key (out of memory?)");
    }
    
    // Generate random nonce
    const size_t NONCE_LEN = crypto_secretbox_NONCEBYTES;
    vector<unsigned char> nonce(NONCE_LEN);
    randombytes_buf(nonce.data(), nonce.size());
    
    // Encrypt the plaintext
    const size_t PLAINTEXT_LEN = plaintext.length();
    const size_t CIPHERTEXT_LEN = crypto_secretbox_MACBYTES + PLAINTEXT_LEN;
    vector<unsigned char> ciphertext(CIPHERTEXT_LEN);
    
    if (crypto_secretbox_easy(
            ciphertext.data(),
            to_unsigned_char(plaintext), PLAINTEXT_LEN,
            nonce.data(),
            encryption_key.data()
        ) != 0) {
        sodium_memzero(encryption_key.data(), encryption_key.size());
        throw runtime_error("Encryption failed");
    }
    
    // Clear sensitive data
    sodium_memzero(encryption_key.data(), encryption_key.size());
    
    EncryptedData result;
    result.nonce = nonce;
    result.ciphertext = ciphertext;
    return result;
}

/**
 * @brief Decrypt encrypted data using master password
 * @param master_password The master password
 * @param nonce The nonce used for encryption
 * @param ciphertext The encrypted data
 * @return The decrypted string
 * @throws runtime_error if decryption fails (wrong password, corrupted data, etc.)
 */
string decrypt_string(const string& master_password,
                      const vector<unsigned char>& nonce, 
                      const vector<unsigned char>& ciphertext) {
    if (nonce.size() != crypto_secretbox_NONCEBYTES) {
        throw runtime_error("Nonce size must be crypto_secretbox_NONCEBYTES bytes");
    }
    if (ciphertext.size() < crypto_secretbox_MACBYTES) {
        throw runtime_error("Ciphertext too short");
    }
    
    // Read salt from res/salt
    const size_t SALT_LEN = crypto_pwhash_SALTBYTES;
    vector<unsigned char> salt(SALT_LEN);
    ifstream salt_file("res/salt", ios::binary);
    if (!salt_file) {
        throw runtime_error("Failed to open res/salt");
    }
    salt_file.read(byte_cast(salt.data()), salt.size());
    salt_file.close();
    if (salt_file.gcount() != SALT_LEN) {
        throw runtime_error("Failed to read salt from res/salt (wrong size)");
    }
    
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
        throw runtime_error("Failed to derive encryption key (out of memory?)");
    }
    
    // Calculate plaintext length
    const size_t PLAINTEXT_LEN = ciphertext.size() - crypto_secretbox_MACBYTES;
    vector<unsigned char> plaintext(PLAINTEXT_LEN);
    
    if (crypto_secretbox_open_easy(
            plaintext.data(),
            ciphertext.data(), ciphertext.size(),
            nonce.data(),
            encryption_key.data()
        ) != 0) {
        sodium_memzero(encryption_key.data(), encryption_key.size());
        throw runtime_error("Decryption failed (wrong password or corrupted data)");
    }
    
    // Clear sensitive data
    sodium_memzero(encryption_key.data(), encryption_key.size());
    
    string result(byte_cast(plaintext.data()), PLAINTEXT_LEN);
    sodium_memzero(plaintext.data(), plaintext.size());
    return result;
}

/**
 * @brief Get a string input from user (visible text)
 * @param prompt The prompt to display
 * @return The entered string
 */
string getInput(const char* prompt) {
    string input;
    int ch;
    
    // echo();  // Show characters as they are typed
    cbreak();
    keypad(stdscr, TRUE);
    
    printw("%s", prompt);
    refresh();
    
    while ((ch = getch()) != '\n' && ch != '\r' && ch != KEY_ENTER) {
        if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') {
            if (input.length() > 0) {
                input.pop_back();
                int y, x;
                getyx(stdscr, y, x);
                move(y, x - 1);
                delch();
                refresh();
            }
        } else if (ch >= 32 && ch <= 126) {
            input += ch;
            addch(ch);
            refresh();
        }
    }
    printw("\n");
    refresh();
    noecho();  // Turn echo back off after input
    return input;
}
