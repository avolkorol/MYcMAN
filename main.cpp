#include <iostream>
#include <string>
#include <fstream>
#include <cstring>
#include <unistd.h>
#include <regex>
#include <sodium.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <algorithm>
#include <vector>
#include <stdexcept>
#include <cstddef>

using namespace std;

// Helper functions for safe byte operations
template<typename T>
const char* byte_cast(const T* ptr) {
    return static_cast<const char*>(static_cast<const void*>(ptr));
}

template<typename T>
char* byte_cast(T* ptr) {
    return static_cast<char*>(static_cast<void*>(ptr));
}

#include "tools.cpp"
#include "first_run.cpp"

/**
 * @brief Verify the master password by attempting to decrypt the stored master_key
 * @param master_password The master password to verify
 * @return true if password is correct, false otherwise
 */
bool verifyMasterPassword(const string& master_password) {
    try {
        // Read salt from res/salt
        const size_t SALT_LEN = crypto_pwhash_SALTBYTES;
        vector<unsigned char> salt(SALT_LEN);
        ifstream salt_file("res/salt", ios::binary);
        if (!salt_file) {
            return false;
        }
        salt_file.read(byte_cast(salt.data()), salt.size());
        salt_file.close();
        if (salt_file.gcount() != SALT_LEN) {
            return false;
        }
        
        // Read nonce + encrypted master_key from res/master_key
        const size_t NONCE_LEN = crypto_secretbox_NONCEBYTES;
        const size_t MASTER_KEY_LEN = 32;
        const size_t ENCRYPTED_MASTER_KEY_LEN = crypto_secretbox_MACBYTES + MASTER_KEY_LEN;
        
        vector<unsigned char> stored_nonce(NONCE_LEN);
        vector<unsigned char> encrypted_master_key(ENCRYPTED_MASTER_KEY_LEN);
        
        ifstream master_key_file("res/master_key", ios::binary);
        if (!master_key_file) {
            return false;
        }
        master_key_file.read(byte_cast(stored_nonce.data()), NONCE_LEN);
        if (master_key_file.gcount() != NONCE_LEN) {
            master_key_file.close();
            return false;
        }
        master_key_file.read(byte_cast(encrypted_master_key.data()), ENCRYPTED_MASTER_KEY_LEN);
        if (master_key_file.gcount() != ENCRYPTED_MASTER_KEY_LEN) {
            master_key_file.close();
            return false;
        }
        master_key_file.close();
        
        // Derive encryption key from master_password + salt using Argon2
        const size_t ENCRYPTION_KEY_LEN = crypto_secretbox_KEYBYTES;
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
            sodium_memzero(encryption_key.data(), encryption_key.size());
            return false;
        }
        
        // Try to decrypt the master_key
        vector<unsigned char> master_key(MASTER_KEY_LEN);
        int result = crypto_secretbox_open_easy(
            master_key.data(),
            encrypted_master_key.data(), ENCRYPTED_MASTER_KEY_LEN,
            stored_nonce.data(),
            encryption_key.data()
        );
        
        // Clear sensitive data
        sodium_memzero(encryption_key.data(), encryption_key.size());
        sodium_memzero(master_key.data(), master_key.size());
        
        return (result == 0);
    }
    catch (...) {
        return false;
    }
}

/**
 * @brief Add a new password entry
 * @param master_password The master password
 * @return 0 on success, -1 on error
 */
int addPassword(const string& master_password) {
    clear();
    printw("=== ADD PASSWORD ===\n\n");
    
    string service = getInput("Service/Website name: ");
    if (service.empty()) {
        printw("Service name cannot be empty!\n");
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    // Sanitize service name for filename (remove special characters)
    string sanitized_service = service;
    replace(sanitized_service.begin(), sanitized_service.end(), '/', '_');
    replace(sanitized_service.begin(), sanitized_service.end(), '\\', '_');
    replace(sanitized_service.begin(), sanitized_service.end(), ' ', '_');
    
    string username = getInput("Username: ");
    string password = getSecret("Password: ");
    
    // Create res/passwords directory if it doesn't exist
    struct stat info;
    if (stat("res/passwords", &info) != 0) {
        if (mkdir("res/passwords", 0700) != 0) {
            printw("Failed to create res/passwords directory\n");
            printw("Press any key to continue...\n");
            getch();
            return -1;
        }
    }
    
    // Format: username\npassword
    string entry_data = username + "\n" + password;
    
    try {
        // Encrypt the entry
        EncryptedData encrypted = encrypt_string(master_password, entry_data);
        
        // Write to file: nonce + ciphertext
        string filename = "res/passwords/" + sanitized_service;
        ofstream out_file(filename, ios::binary);
        if (!out_file) {
            printw("Failed to create password file\n");
            printw("Press any key to continue...\n");
            getch();
            return -1;
        }
        
        out_file.write(byte_cast(encrypted.nonce.data()), encrypted.nonce.size());
        out_file.write(byte_cast(encrypted.ciphertext.data()), encrypted.ciphertext.size());
        out_file.close();
        
        if (!out_file.good()) {
            printw("Failed to write password file\n");
            printw("Press any key to continue...\n");
            getch();
            return -1;
        }
        
        printw("\nPassword saved successfully!\n");
        printw("Press any key to continue...\n");
        getch();
        return 0;
    }
    catch (const exception& e) {
        printw("Error: %s\n", e.what());
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
}

/**
 * @brief Lookup and retrieve a password entry
 * @param master_password The master password
 * @return 0 on success, -1 on error
 */
int lookupPassword(const string& master_password) {
    clear();
    printw("=== LOOKUP PASSWORD ===\n\n");
    
    // List available services
    DIR* dir = opendir("res/passwords");
    if (dir == nullptr) {
        printw("No passwords stored yet.\n");
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    vector<string> services;
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] != '.') {  // Skip hidden files
            services.push_back(entry->d_name);
        }
    }
    closedir(dir);
    
    if (services.empty()) {
        printw("No passwords stored yet.\n");
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    // Display available services
    printw("Available services:\n");
    for (size_t i = 0; i < services.size(); i++) {
        printw("  %zu. %s\n", i + 1, services[i].c_str());
    }
    printw("\n");
    
    string service_input = getInput("Enter service name or number: ");
    
    string selected_service;
    // Check if input is a number
    try {
        size_t index = stoul(service_input) - 1;
        if (index < services.size()) {
            selected_service = services[index];
        } else {
            selected_service = service_input;
        }
    } catch (...) {
        selected_service = service_input;
    }
    
    // Read and decrypt the password file
    string filename = "res/passwords/" + selected_service;
    ifstream in_file(filename, ios::binary);
    if (!in_file) {
        printw("Service not found!\n");
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    // Read nonce and ciphertext
    const size_t NONCE_LEN = crypto_secretbox_NONCEBYTES;
    const size_t MIN_CIPHERTEXT_LEN = crypto_secretbox_MACBYTES;
    
    vector<unsigned char> nonce(NONCE_LEN);
    in_file.read(byte_cast(nonce.data()), NONCE_LEN);
    
    if (in_file.gcount() != NONCE_LEN) {
        printw("Invalid password file (failed to read nonce)!\n");
        in_file.close();
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    // Read remaining data (ciphertext) - read until EOF
    vector<unsigned char> ciphertext;
    char buffer[4096];
    while (in_file.read(buffer, sizeof(buffer))) {
        ciphertext.insert(ciphertext.end(), buffer, buffer + sizeof(buffer));
    }
    // Add any remaining bytes
    streamsize remaining = in_file.gcount();
    if (remaining > 0) {
        ciphertext.insert(ciphertext.end(), buffer, buffer + remaining);
    }
    in_file.close();
    
    if (ciphertext.size() < MIN_CIPHERTEXT_LEN) {
        printw("Invalid password file!\n");
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
    
    try {
        // Decrypt the entry
        string decrypted = decrypt_string(master_password, nonce, ciphertext);
        
        // Parse username and password
        size_t newline_pos = decrypted.find('\n');
        if (newline_pos == string::npos) {
            printw("Invalid password file format!\n");
            printw("Press any key to continue...\n");
            getch();
            return -1;
        }
        
        string username = decrypted.substr(0, newline_pos);
        string password = decrypted.substr(newline_pos + 1);
        
        // Display password information
        printw("\n");
        printw("Service: %s\n", selected_service.c_str());
        printw("Username: %s\n", username.c_str());
        printw("Password: %s\n", password.c_str());
        refresh();
        
        printw("\nPress any key to continue...\n");
        refresh();
        getch();
        return 0;
    }
    catch (const exception& e) {
        printw("Error: %s\n", e.what());
        printw("Press any key to continue...\n");
        getch();
        return -1;
    }
}

int main() {
    // Initialize libsodium
    if (sodium_init() < 0) {
        cerr << "Failed to initialize libsodium" << endl;
        return 1;
    }
    
    initscr();
    noecho();
    cbreak();
    keypad(stdscr, TRUE);
    
    printw("Welcome to MYcMAN!\n");
    refresh();
    
    // Check if first run
    try {
        ifstream key("res/master_key");
        if (!key.is_open()) {
            throw runtime_error("Failed to open key file");
        }
        key.close();
    }
    catch (const exception& e) {
        if (strcmp(e.what(), "Error: Failed to open key file") != 0) {
            printw("Key file not found. This seems to be the first run.\n");
            refresh();
            if (first_run() != 0) {
                printw("Failed to initialize. Exiting.\n");
                refresh();
                getch();
                endwin();
                return -1;
            }
        } else {
            printw("Error: %s\n", e.what());
            refresh();
            getch();
            endwin();
            return -1;
        }
    }
    
    // Get and verify master password
    string master_password;
    int attempts = 0;
    const int MAX_ATTEMPTS = 3;
    
    while (attempts < MAX_ATTEMPTS) {
        master_password = getSecret("Enter master password: ");
        
        if (verifyMasterPassword(master_password)) {
            clear();
            printw("Password verified successfully!\n");
            refresh();
            napms(1000);  // Brief pause (1 second) to show success message
            break;
        } else {
            attempts++;
            clear();
            printw("Incorrect password!\n");
            if (attempts < MAX_ATTEMPTS) {
                printw("Attempts remaining: %d\n\n", MAX_ATTEMPTS - attempts);
                refresh();
            } else {
                printw("Maximum attempts reached. Exiting.\n");
                refresh();
                getch();
                endwin();
                return 1;
            }
        }
    }
    
    // Main menu loop
    while (true) {
        clear();
        printw("=== MYcMAN Password Manager ===\n\n");
        printw("1. Add password\n");
        printw("2. Lookup password\n");
        printw("3. Exit\n\n");
        printw("Select option: ");
        refresh();
        
        int choice = getch();
        printw("%c\n", choice);
        refresh();
        
        if (choice == '1') {
            addPassword(master_password);
        } else if (choice == '2') {
            lookupPassword(master_password);
        } else if (choice == '3' || choice == 'q' || choice == 'Q') {
            break;
        } else {
            printw("Invalid option!\n");
            printw("Press any key to continue...\n");
            refresh();
            getch();
        }
    }
    
    // Clear master password from memory
    sodium_memzero(master_password.data(), master_password.length());
    
    endwin();
    return 0;
}