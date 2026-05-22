#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstring>
#include <algorithm>
#include <iomanip>

#ifdef _WIN32
#include <windows.h>
#endif

// --- AES-128 Implementation ---
// Based on tiny-AES-c (Public Domain / MIT)
namespace AES {
    // S-box
    static const uint8_t sbox[256] = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16 
    };

    // Inverse S-box
    static const uint8_t rsbox[256] = {
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d 
    };

    // Rcon
    static const uint8_t Rcon[11] = {
        0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 
    };

    void KeyExpansion(const uint8_t* key, uint32_t* w) {
        uint32_t i;
        uint8_t tempa[4]; 

        for (i = 0; i < 4; ++i) {
            w[i] = (key[4 * i] << 24) | (key[4 * i + 1] << 16) |
                   (key[4 * i + 2] << 8) | (key[4 * i + 3]);
        }

        for (i = 4; i < 44; ++i) {
            uint32_t temp = w[i - 1];
            if (i % 4 == 0) {
                // RotWord
                tempa[0] = (temp >> 16) & 0xff;
                tempa[1] = (temp >> 8) & 0xff;
                tempa[2] = temp & 0xff;
                tempa[3] = (temp >> 24) & 0xff;

                // SubWord
                tempa[0] = sbox[tempa[0]];
                tempa[1] = sbox[tempa[1]];
                tempa[2] = sbox[tempa[2]];
                tempa[3] = sbox[tempa[3]];

                temp = (tempa[0] << 24) | (tempa[1] << 16) | (tempa[2] << 8) | tempa[3];
                temp ^= (Rcon[i / 4] << 24);
            }
            w[i] = w[i - 4] ^ temp;
        }
    }

    void AddRoundKey(uint8_t state[4][4], const uint32_t* w) {
        for (int c = 0; c < 4; ++c) {
            uint32_t keyWord = w[c];
            state[0][c] ^= (keyWord >> 24) & 0xff;
            state[1][c] ^= (keyWord >> 16) & 0xff;
            state[2][c] ^= (keyWord >> 8) & 0xff;
            state[3][c] ^= keyWord & 0xff;
        }
    }

    void InvSubBytes(uint8_t state[4][4]) {
        for (int i = 0; i < 4; ++i) {
            for (int j = 0; j < 4; ++j) {
                state[i][j] = rsbox[state[i][j]];
            }
        }
    }

    void InvShiftRows(uint8_t state[4][4]) {
        uint8_t temp;
        // Row 1
        temp = state[1][3];
        state[1][3] = state[1][2];
        state[1][2] = state[1][1];
        state[1][1] = state[1][0];
        state[1][0] = temp;
        // Row 2
        temp = state[2][0];
        state[2][0] = state[2][2];
        state[2][2] = temp;
        temp = state[2][1];
        state[2][1] = state[2][3];
        state[2][3] = temp;
        // Row 3
        temp = state[3][0];
        state[3][0] = state[3][1];
        state[3][1] = state[3][2];
        state[3][2] = state[3][3];
        state[3][3] = temp;
    }

    uint8_t gmul(uint8_t a, uint8_t b) {
        uint8_t p = 0;
        for (int i = 0; i < 8; ++i) {
            if (b & 1) p ^= a;
            bool hi_bit_set = (a & 0x80);
            a <<= 1;
            if (hi_bit_set) a ^= 0x1b;
            b >>= 1;
        }
        return p;
    }

    void InvMixColumns(uint8_t state[4][4]) {
        uint8_t temp[4];
        for (int c = 0; c < 4; ++c) {
            for (int r = 0; r < 4; ++r) temp[r] = state[r][c];
            state[0][c] = gmul(0x0e, temp[0]) ^ gmul(0x0b, temp[1]) ^ gmul(0x0d, temp[2]) ^ gmul(0x09, temp[3]);
            state[1][c] = gmul(0x09, temp[0]) ^ gmul(0x0e, temp[1]) ^ gmul(0x0b, temp[2]) ^ gmul(0x0d, temp[3]);
            state[2][c] = gmul(0x0d, temp[0]) ^ gmul(0x09, temp[1]) ^ gmul(0x0e, temp[2]) ^ gmul(0x0b, temp[3]);
            state[3][c] = gmul(0x0b, temp[0]) ^ gmul(0x0d, temp[1]) ^ gmul(0x09, temp[2]) ^ gmul(0x0e, temp[3]);
        }
    }

    void InvCipher(uint8_t* in, uint8_t* out, const uint32_t* w) {
        uint8_t state[4][4];
        for (int i = 0; i < 4; ++i) {
            for (int j = 0; j < 4; ++j) {
                state[j][i] = in[i * 4 + j];
            }
        }

        AddRoundKey(state, w + 40);

        for (int round = 9; round > 0; --round) {
            InvShiftRows(state);
            InvSubBytes(state);
            AddRoundKey(state, w + round * 4);
            InvMixColumns(state);
        }

        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, w);

        for (int i = 0; i < 4; ++i) {
            for (int j = 0; j < 4; ++j) {
                out[i * 4 + j] = state[j][i];
            }
        }
    }

    void DecryptECB(std::vector<uint8_t>& data, const std::vector<uint8_t>& key) {
        if (key.size() != 16) return;
        
        uint32_t w[44];
        KeyExpansion(key.data(), w);

        for (size_t i = 0; i < data.size(); i += 16) {
            if (i + 16 > data.size()) break;
            
            uint8_t block[16];
            uint8_t out_block[16];
            
            std::memcpy(block, &data[i], 16);
            InvCipher(block, out_block, w);
            std::memcpy(&data[i], out_block, 16);
        }
    }
}

// --- Base64 Decode ---
std::vector<uint8_t> base64_decode(const std::string &in) {
    std::string out;
    std::vector<int> T(256, -1);
    for (int i = 0; i < 64; i++) T["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[i]] = i;

    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (T[c] == -1) break;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) {
            out.push_back(char((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return std::vector<uint8_t>(out.begin(), out.end());
}

// --- Hex Helpers ---
std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        char byte = (char)strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

// --- Main NCM Logic ---
void process_file(const std::wstring& filePath) {
    // Convert wstring to string for display (simple conversion)
    std::string filePathStr;
    for (char c : std::string(filePath.begin(), filePath.end())) filePathStr += c; // Simplified
    std::cout << "Processing: " << filePathStr << std::endl;

    FILE* file = NULL;
#ifdef _WIN32
    file = _wfopen(filePath.c_str(), L"rb");
#else
    std::string path(filePath.begin(), filePath.end());
    file = fopen(path.c_str(), "rb");
#endif

    if (!file) {
        std::cerr << "Failed to open file." << std::endl;
        return;
    }

    // 1. Header (10 bytes)
    char header[10];
    if (fread(header, 1, 10, file) != 10) {
        std::cerr << "File too short (header)." << std::endl;
        fclose(file);
        return;
    }
    
    const uint8_t magic_cten[] = {0x43, 0x54, 0x45, 0x4E, 0x46, 0x44, 0x41, 0x4D}; // CTENFDAM
    const uint8_t magic_ctgap[] = {0x43, 0x54, 0x47, 0x41, 0x50, 0x48, 0x41, 0x47}; // CTGAP...
    
    if (std::memcmp(header, magic_cten, 8) != 0 && std::memcmp(header, magic_ctgap, 8) != 0) {
        std::cerr << "Warning: Invalid NCM file header. Continuing anyway..." << std::endl;
    }

    // 2. RC4 Key
    uint32_t keyLen;
    if (fread(&keyLen, 1, 4, file) != 4) { fclose(file); return; }
    
    std::cout << "Key Length: " << keyLen << std::endl;
    if (keyLen > 10000 || keyLen == 0) {
         std::cerr << "Invalid key length. Aborting." << std::endl;
         fclose(file);
         return;
    }

    std::vector<uint8_t> keyData(keyLen);
    if (fread(keyData.data(), 1, keyLen, file) != keyLen) { fclose(file); return; }
    
    std::vector<uint8_t> coreKey = hex_to_bytes("687A4852416D736F356B496E62617857");
    
    // Auto-detect XOR key
    bool keyDecrypted = false;
    uint8_t detectedXor = 0x64;
    
    // Approach 1: XOR then Decrypt (Standard NCM?)
    std::cout << "Attempting Approach 1: XOR before Decrypt..." << std::endl;
    std::vector<uint8_t> tryKey1 = keyData;
    for (auto& b : tryKey1) b ^= 0x64;
    AES::DecryptECB(tryKey1, coreKey);
    
    const char* keyPrefix = "neteasecloudmusic";
    if (tryKey1.size() > 17 && std::memcmp(tryKey1.data(), keyPrefix, 17) == 0) {
        keyDecrypted = true;
        keyData = tryKey1;
        std::cout << "Key decrypted successfully with Approach 1 (XOR 0x64 before Decrypt)." << std::endl;
    } 
    
    // Approach 2: Decrypt then XOR
    if (!keyDecrypted) {
        std::cout << "Attempting Approach 2: Decrypt before XOR..." << std::endl;
        std::vector<uint8_t> tryKey2 = keyData; // Original data
        AES::DecryptECB(tryKey2, coreKey);      // Decrypt first
        for (auto& b : tryKey2) b ^= 0x64;      // Then XOR
        
        if (tryKey2.size() > 17 && std::memcmp(tryKey2.data(), keyPrefix, 17) == 0) {
            keyDecrypted = true;
            keyData = tryKey2;
            std::cout << "Key decrypted successfully with Approach 2 (Decrypt before XOR 0x64)." << std::endl;
        }
    }

    // Brute Force if both failed
    if (!keyDecrypted) {
        std::cout << "Standard decryption failed. Attempting brute-force XOR (Approach 1)..." << std::endl;
        for (int x = 0; x < 256; ++x) {
            if (x == 0x64) continue;
            
            // Try Approach 1
            std::vector<uint8_t> tryKey = keyData;
            for (auto& b : tryKey) b ^= x;
            AES::DecryptECB(tryKey, coreKey);
            
            if (tryKey.size() > 17 && std::memcmp(tryKey.data(), keyPrefix, 17) == 0) {
                keyDecrypted = true;
                keyData = tryKey;
                detectedXor = x;
                std::cout << "Key decrypted successfully with XOR 0x" << std::hex << x << std::dec << " (Approach 1)." << std::endl;
                break;
            }
            
            // Try Approach 2
            tryKey = keyData;
            AES::DecryptECB(tryKey, coreKey);
            for (auto& b : tryKey) b ^= x;
             if (tryKey.size() > 17 && std::memcmp(tryKey.data(), keyPrefix, 17) == 0) {
                keyDecrypted = true;
                keyData = tryKey;
                detectedXor = x;
                std::cout << "Key decrypted successfully with XOR 0x" << std::hex << x << std::dec << " (Approach 2)." << std::endl;
                break;
            }
        }
    }

    if (!keyDecrypted) {
        std::cerr << "Error: Failed to decrypt key with any XOR mask." << std::endl;
        fclose(file);
        return;
    }

    // Remove PKCS7 padding
    uint8_t pad = keyData.back();
    if (pad > 0 && pad <= 16) {
        keyData.resize(keyData.size() - pad);
    }
    
    if (keyData.size() <= 17) {
        std::cerr << "Error: Key too short after decryption." << std::endl;
        fclose(file);
        return;
    }
    
    std::vector<uint8_t> rc4Key(keyData.begin() + 17, keyData.end());

    // 3. Metadata
    uint32_t metaLen;
    if (fread(&metaLen, 1, 4, file) != 4) { fclose(file); return; }
    std::cout << "Meta Length: " << metaLen << std::endl;
    
    std::string format = "mp3";

    if (metaLen > 0 && metaLen < 1000000) { // Sanity check
        std::vector<uint8_t> metaData(metaLen);
        if (fread(metaData.data(), 1, metaLen, file) != metaLen) { fclose(file); return; }
        for (auto& b : metaData) b ^= 0x63;

        std::string metaStr(metaData.begin(), metaData.end());
        size_t idx = metaStr.find("163 key(Don't modify):");
        if (idx != std::string::npos) {
            std::string b64Str = metaStr.substr(idx + 22);
            std::vector<uint8_t> encMeta = base64_decode(b64Str);
            
            std::vector<uint8_t> metaKey = hex_to_bytes("2331346C6A6B5F215C5D2630553C2728");
            AES::DecryptECB(encMeta, metaKey);
            
            // Remove padding
            if (!encMeta.empty()) {
                pad = encMeta.back();
                if (pad > 0 && pad <= 16) encMeta.resize(encMeta.size() - pad);
            }

            std::string jsonStr(encMeta.begin(), encMeta.end());
            if (jsonStr.find("music:") == 0) jsonStr = jsonStr.substr(6);
            
            size_t fmtIdx = jsonStr.find("\"format\":\"");
            if (fmtIdx != std::string::npos) {
                size_t start = fmtIdx + 10;
                size_t end = jsonStr.find("\"", start);
                if (end != std::string::npos) {
                    format = jsonStr.substr(start, end - start);
                }
            }
            std::cout << "Detected format: " << format << std::endl;
        }
    } else {
        std::cout << "Skipping metadata (length 0 or invalid)." << std::endl;
    }

    // 4. CRC (4 bytes) + Gap (5 bytes)
    fseek(file, 9, SEEK_CUR);

    // 5. Image
    uint32_t imgLen;
    if (fread(&imgLen, 1, 4, file) != 4) { fclose(file); return; }
    std::cout << "Image Length: " << imgLen << std::endl;
    if (imgLen > 0) {
        fseek(file, imgLen, SEEK_CUR);
    }

    // Detect Audio Algorithm and Offset
    // We try to decrypt the first block with different methods to find a valid audio header.
    
    long audioStartPosBase = ftell(file);
    
    // Scan Configuration
    struct ScanResult {
        int gap;
        int keyOffset;
        int rc4Drop;
        int maskOffset; // New parameter
        bool useStandardRC4;
        bool success;
    } result = {0, 17, 0, 0, false, false};

    std::cout << "Auto-detecting encryption parameters..." << std::endl;

    // Expanded Scan Range
    // We prioritize checking common cases first for performance and accuracy
    std::vector<int> commonMaskOffsets = {1, 0, 2, 3, 4, 5}; 
    // Add rest of offsets if needed, but usually it's 0 or 1.
    // Let's check 0-255 just to be safe, but check 0,1 first.
    
    // Optimized loops
    for (int gap = 0; gap <= 256; ++gap) { 
        // Read probe data once per gap
        int currentGap = gap; // Simplified gap logic (remove negative jitter for now, trust gap)
        
        fseek(file, audioStartPosBase + currentGap, SEEK_SET);
        uint8_t testBuf[32];
        size_t n = fread(testBuf, 1, 32, file);
        if (n < 4) continue;

        // Try Key Offsets
        int keyOffsets[] = {17, 0};
        for (int kOff : keyOffsets) {
            if (kOff == 17 && keyData.size() <= 17) continue;
            
            std::vector<uint8_t> currentRC4Key;
            if (kOff < keyData.size())
                currentRC4Key.assign(keyData.begin() + kOff, keyData.end());
            else
                currentRC4Key = keyData;

            if (currentRC4Key.empty()) continue;

            // Try RC4 Drops
            int drops[] = {0, 1024};
            for (int drop : drops) {

                // Prepare S-Box
                std::vector<uint8_t> box(256);
                for (int i = 0; i < 256; ++i) box[i] = i;
                uint8_t j = 0;
                for (int i = 0; i < 256; ++i) {
                    j = (j + box[i] + currentRC4Key[i % currentRC4Key.size()]) & 0xff;
                    std::swap(box[i], box[j]);
                }

                // Apply RC4 Drop
                int si_drop = 0, sj_drop = 0;
                if (drop > 0) {
                    for (int d = 0; d < drop; ++d) {
                        si_drop = (si_drop + 1) & 0xff;
                        sj_drop = (sj_drop + box[si_drop]) & 0xff;
                        std::swap(box[si_drop], box[sj_drop]);
                    }
                }

                // 1. Try Static Mask
                {
                    std::vector<uint8_t> mask(256);
                    for (int i = 0; i < 256; ++i) {
                        uint8_t a = box[i];
                        uint8_t b = box[(i + a) & 0xff];
                        mask[i] = box[(a + b) & 0xff];
                    }
                    
                    // Try Mask Offsets (0..255)
                    // We try 0, 1, ... 255.
                    for (int mOff = 0; mOff < 256; ++mOff) {
                        uint8_t dec[32];
                        std::memcpy(dec, testBuf, 32);
                        for (int i = 0; i < n; ++i) dec[i] ^= mask[(i + mOff) & 0xff];
                        
                        if (std::memcmp(dec, "fLaC", 4) == 0 || 
                            std::memcmp(dec, "ID3", 3) == 0 ||
                            std::memcmp(dec, "OggS", 4) == 0 ||
                            (dec[0] == 0xFF && (dec[1] & 0xE0) == 0xE0)) {
                            
                            std::cout << "MATCH FOUND! Gap: " << currentGap 
                                      << ", KeyOff: " << kOff 
                                      << ", Drop: " << drop
                                      << ", MaskOff: " << mOff
                                      << ", Method: Static Mask" << std::endl;
                            result.gap = currentGap;
                            result.keyOffset = kOff;
                            result.rc4Drop = drop;
                            result.maskOffset = mOff;
                            result.useStandardRC4 = false;
                            result.success = true;
                            goto ScanDone;
                        }
                    }
                }

                // 2. Try Standard RC4
                {
                    uint8_t dec[32];
                    std::memcpy(dec, testBuf, 32);
                    std::vector<uint8_t> sBox = box; // Copy state after KSA (and Drop)
                    int si = si_drop, sj = sj_drop;
                    
                    for (int i = 0; i < n; ++i) {
                        si = (si + 1) & 0xff;
                        sj = (sj + sBox[si]) & 0xff;
                        std::swap(sBox[si], sBox[sj]);
                        dec[i] ^= sBox[(sBox[si] + sBox[sj]) & 0xff];
                    }

                    if (std::memcmp(dec, "fLaC", 4) == 0 || 
                        std::memcmp(dec, "ID3", 3) == 0 ||
                        std::memcmp(dec, "OggS", 4) == 0 ||
                        (dec[0] == 0xFF && (dec[1] & 0xE0) == 0xE0)) {
                        
                        std::cout << "MATCH FOUND! Gap: " << currentGap 
                                  << ", KeyOff: " << kOff 
                                  << ", Drop: " << drop
                                  << ", Method: Standard RC4" << std::endl;
                        result.gap = currentGap;
                        result.keyOffset = kOff;
                        result.rc4Drop = drop;
                        result.useStandardRC4 = true;
                        result.success = true;
                        goto ScanDone;
                    }
                }
            }
        }
    }

ScanDone:
    if (!result.success) {
        std::cout << "Warning: No standard audio header detected. Defaulting to standard NCM (Static Mask, MaskOffset 1)." << std::endl;
        // Default settings
        result.gap = 0;
        result.keyOffset = 17;
        result.rc4Drop = 0;
        result.maskOffset = 1; // Default to 1 based on analysis
        result.useStandardRC4 = false;
        
        // DEBUG: Dump output for analysis
        std::cout << "Debug: Decrypted first 16 bytes with default settings:" << std::endl;
         fseek(file, audioStartPosBase, SEEK_SET);
         uint8_t dBuf[16];
         fread(dBuf, 1, 16, file);
         
         // Re-gen default mask
         std::vector<uint8_t> dKey;
         if (keyData.size() > 17) dKey.assign(keyData.begin()+17, keyData.end());
         else dKey = keyData;
         
         std::vector<uint8_t> dBox(256);
         for(int i=0; i<256; ++i) dBox[i]=i;
         uint8_t dj=0;
         for(int i=0; i<256; ++i) {
             dj = (dj + dBox[i] + dKey[i % dKey.size()]) & 0xff;
             std::swap(dBox[i], dBox[dj]);
         }
         std::vector<uint8_t> dMask(256);
         for(int i=0; i<256; ++i) {
             uint8_t a = dBox[i];
             uint8_t b = dBox[(i+a)&0xff];
             dMask[i] = dBox[(a+b)&0xff];
         }
         
         for(int i=0; i<16; ++i) {
             std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)(dBuf[i] ^ dMask[(i + result.maskOffset) & 0xff]) << " ";
         }
         std::cout << std::dec << std::endl;
    }

    // Apply configuration
    fseek(file, audioStartPosBase + result.gap, SEEK_SET);
    std::vector<uint8_t> finalRC4Key;
    if (result.keyOffset < keyData.size())
        finalRC4Key.assign(keyData.begin() + result.keyOffset, keyData.end());
    else
        finalRC4Key = keyData;

    // Re-init S-Box with final key
    std::vector<uint8_t> box(256);
    for (int i = 0; i < 256; ++i) box[i] = i;
    uint8_t j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + box[i] + finalRC4Key[i % finalRC4Key.size()]) & 0xff;
        std::swap(box[i], box[j]);
    }
    
    // Apply Drop and preserve state
    int si = 0, sj = 0;
    if (result.rc4Drop > 0) {
        for (int d = 0; d < result.rc4Drop; ++d) {
            si = (si + 1) & 0xff;
            sj = (sj + box[si]) & 0xff;
            std::swap(box[si], box[sj]);
        }
    }

    std::vector<uint8_t> mask(256);
    // Only needed for Static Mask
    if (!result.useStandardRC4) {
        for (int i = 0; i < 256; ++i) {
            uint8_t a = box[i];
            uint8_t b = box[(i + a) & 0xff];
            mask[i] = box[(a + b) & 0xff];
        }
    }

    std::wstring outPath = filePath.substr(0, filePath.find_last_of(L'.')) + L"." + std::wstring(format.begin(), format.end());
    
    FILE* outFile = NULL;
#ifdef _WIN32
    outFile = _wfopen(outPath.c_str(), L"wb");
#else
    std::string outPathStr(outPath.begin(), outPath.end());
    outFile = fopen(outPathStr.c_str(), "wb");
#endif

    if (!outFile) {
        std::cerr << "Failed to create output file." << std::endl;
        fclose(file);
        return;
    }

    const size_t bufSize = 32768; 
    std::vector<uint8_t> buffer(bufSize);
    size_t bytesRead;
    size_t streamOffset = 0; 
    
    // si, sj are already initialized (0 or after drop)

    while ((bytesRead = fread(buffer.data(), 1, bufSize, file)) > 0) {
        if (result.useStandardRC4) {
            for (size_t i = 0; i < bytesRead; ++i) {
                si = (si + 1) & 0xff;
                sj = (sj + box[si]) & 0xff; 
                std::swap(box[si], box[sj]);
                buffer[i] ^= box[(box[si] + box[sj]) & 0xff];
            }
        } else {
            // Static Mask Mode
            for (size_t i = 0; i < bytesRead; ++i) {
                buffer[i] ^= mask[(streamOffset + i + result.maskOffset) & 0xff]; 
            }
        }
        streamOffset += bytesRead;
        fwrite(buffer.data(), 1, bytesRead, outFile);
    }

    std::cout << "Done! Output: " << std::string(outPath.begin(), outPath.end()) << std::endl;
    fclose(file);
    fclose(outFile);
}

#ifdef _WIN32
int main() {
    // Fetch command line arguments as wide strings
    int argc;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    
    // Enable Unicode console output (optional)
    SetConsoleOutputCP(CP_UTF8); 

    if (argc < 2) {
        std::cout << "Usage: Drag and drop .ncm files onto this executable." << std::endl;
        std::cout << "\nPress Enter to exit...";
        std::cin.get();
        LocalFree(argv);
        return 1;
    }

    for (int i = 1; i < argc; ++i) {
        process_file(argv[i]);
        std::cout << "----------------------------------------" << std::endl;
    }
    
    LocalFree(argv);
    return 0;
}
#else
int main(int argc, char* argv[]) {
    if (argc < 2) return 1;
    for (int i = 1; i < argc; ++i) {
        std::string p(argv[i]);
        std::wstring wp(p.begin(), p.end());
        process_file(wp);
    }
    return 0;
}
#endif
