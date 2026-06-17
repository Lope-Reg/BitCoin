/**
 * ============================================================================
 *  SHA-256 哈希算法 — 从零实现
 * ============================================================================
 *
 *  【原理说明】
 *  SHA-256 是 Bitcoin 的基石。它将任意长度的输入转换为 256 位（32 字节）的哈希值。
 *
 *  特性：
 *    1. 单向性：无法从哈希值反推原始数据
 *    2. 雪崩效应：输入改变 1 位，输出完全不同
 *    3. 抗碰撞：极难找到两个不同输入产生相同哈希
 *
 *  Bitcoin 中的应用：
 *    - 区块哈希：每个区块的唯一指纹
 *    - 工作量证明：矿工寻找满足条件的哈希
 *    - Merkle Tree：交易的树状哈希结构
 *    - 地址生成：公钥 → 哈希 → 比特币地址
 *
 *  算法流程：
 *    1. 消息填充（Padding）→ 使其长度 ≡ 448 (mod 512)
 *    2. 附加原始消息长度（64 位）
 *    3. 将消息分成 512 位（64 字节）的块
 *    4. 对每个块进行 64 轮压缩运算
 *    5. 输出 256 位哈希值
 * ============================================================================
 */

#ifndef SHA256_H
#define SHA256_H

#include <cstdint>
#include <cstring>
#include <string>
#include <sstream>
#include <iomanip>

class SHA256 {
public:
    // 主接口：计算 SHA-256 哈希
    static std::string hash(const std::string& message) {
        uint8_t digest[32];
        compute(message.c_str(), message.length(), digest);
        return bytesToHex(digest, 32);
    }

    // 计算两次 SHA-256（Bitcoin 中常用：SHA256d = SHA256(SHA256(data))）
    static std::string doubleHash(const std::string& message) {
        return hash(hash(message));
    }

private:
    // ========== SHA-256 常量 ==========
    // 前 64 个质数的立方根的小数部分前 32 位
    // 这些常数消除了"弱输入"的可能性，确保算法的随机性
    static constexpr uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    // 初始哈希值：前 8 个质数的平方根的小数部分前 32 位
    static constexpr uint32_t H0_INIT[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    // ========== 位运算辅助函数 ==========

    // 循环右移：将 x 的二进制位向右移动 n 位，溢出的位从左边补回
    // 例：ROTR(0b11010, 2) = 0b10110
    static uint32_t rotr(uint32_t x, int n) {
        return (x >> n) | (x << (32 - n));
    }

    // 右移（非循环）
    static uint32_t shr(uint32_t x, int n) {
        return x >> n;
    }

    // Σ0 函数：用于消息扩展
    // Σ0(x) = ROTR(7) XOR ROTR(18) XOR SHR(3)
    static uint32_t Sigma0(uint32_t x) {
        return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3);
    }

    // Σ1 函数：用于消息扩展
    // Σ1(x) = ROTR(17) XOR ROTR(19) XOR SHR(10)
    static uint32_t Sigma1(uint32_t x) {
        return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10);
    }

    // σ0 函数：用于压缩
    // σ0(x) = ROTR(2) XOR ROTR(13) XOR ROTR(22)
    static uint32_t sigma0(uint32_t x) {
        return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
    }

    // σ1 函数：用于压缩
    // σ1(x) = ROTR(6) XOR ROTR(11) XOR ROTR(25)
    static uint32_t sigma1(uint32_t x) {
        return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
    }

    // Ch（Choose）函数：如果 e 为真，选 f，否则选 g
    // Ch(e,f,g) = (e AND f) XOR (NOT e AND g)
    static uint32_t Ch(uint32_t e, uint32_t f, uint32_t g) {
        return (e & f) ^ (~e & g);
    }

    // Maj（Majority）函数：看 a,b,c 中多数位是 0 还是 1
    // Maj(a,b,c) = (a AND b) XOR (a AND c) XOR (b AND c)
    static uint32_t Maj(uint32_t a, uint32_t b, uint32_t c) {
        return (a & b) ^ (a & c) ^ (b & c);
    }

    // ========== 核心压缩函数 ==========
    // 对一个 512 位（64 字节）的消息块进行 64 轮压缩
    static void transform(uint32_t state[8], const uint8_t block[64]) {
        uint32_t W[64];  // 消息调度数组

        // 步骤 1：将 64 字节块拆分为 16 个 32 位大端整数
        for (int i = 0; i < 16; i++) {
            W[i] = ((uint32_t)block[i * 4] << 24) |
                   ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) |
                   ((uint32_t)block[i * 4 + 3]);
        }

        // 步骤 2：消息扩展 —— 将 16 个字扩展到 64 个字
        // 这创造了消息的"回声"，使得每个压缩轮都依赖于整个消息
        for (int i = 16; i < 64; i++) {
            W[i] = Sigma1(W[i-2]) + W[i-7] + Sigma0(W[i-15]) + W[i-16];
        }

        // 步骤 3：初始化工作变量
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        // 步骤 4：64 轮压缩
        // 每一轮都像一个齿轮，将输入位充分混合
        for (int i = 0; i < 64; i++) {
            // T1 = h + σ1(e) + Ch(e,f,g) + K[i] + W[i]
            // h: 上一轮的输出
            // σ1(e): 扩散 e 的位
            // Ch(e,f,g): 条件选择，引入非线性
            // K[i]: 轮常数，消除弱输入
            // W[i]: 消息字
            uint32_t T1 = h + sigma1(e) + Ch(e, f, g) + K[i] + W[i];

            // T2 = σ0(a) + Maj(a,b,c)
            uint32_t T2 = sigma0(a) + Maj(a, b, c);

            // 更新工作变量（类似齿轮转动）
            h = g;
            g = f;
            f = e;
            e = d + T1;  // T1 加到 d 上
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        // 步骤 5：将压缩结果加到初始状态上
        // 这确保了即使只改变一个消息块，最终哈希也会完全不同
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    // ========== 完整的 SHA-256 计算 ==========
    static void compute(const char* message, size_t len, uint8_t digest[32]) {
        // 初始化哈希状态
        uint32_t state[8];
        memcpy(state, H0_INIT, sizeof(H0_INIT));

        // 计算填充后的总长度
        // 填充规则：先加 1 位 "1"，再加若干 "0"，最后加 64 位原始长度
        // 使总长度 ≡ 0 (mod 64 字节)
        uint64_t bitLen = len * 8;
        size_t paddedLen = len + 1;  // +1 for the 0x80 byte
        while (paddedLen % 64 != 56) {
            paddedLen++;
        }
        paddedLen += 8;  // +8 for the 64-bit length

        // 处理所有完整的 64 字节块
        size_t offset = 0;
        uint8_t block[64];

        // 处理消息中的完整块
        while (offset + 64 <= len) {
            memcpy(block, message + offset, 64);
            transform(state, block);
            offset += 64;
        }

        // 处理最后一个块（包含填充）
        size_t remaining = len - offset;
        memset(block, 0, 64);
        if (remaining > 0) {
            memcpy(block, message + offset, remaining);
        }

        // 添加 0x80（二进制：10000000）—— 这是填充的"1"位
        block[remaining] = 0x80;

        // 如果剩余空间不足 8 字节（放不下长度），先处理这个块
        if (remaining >= 56) {
            transform(state, block);
            memset(block, 0, 64);
        }

        // 在最后 8 字节写入原始消息的位长度（大端序）
        for (int i = 0; i < 8; i++) {
            block[64 - 1 - i] = (uint8_t)(bitLen >> (i * 8));
        }
        transform(state, block);

        // 将最终状态转换为字节数组（大端序）
        for (int i = 0; i < 8; i++) {
            digest[i * 4]     = (uint8_t)(state[i] >> 24);
            digest[i * 4 + 1] = (uint8_t)(state[i] >> 16);
            digest[i * 4 + 2] = (uint8_t)(state[i] >> 8);
            digest[i * 4 + 3] = (uint8_t)(state[i]);
        }
    }

    // 字节数组转十六进制字符串
    static std::string bytesToHex(const uint8_t* data, size_t len) {
        std::stringstream ss;
        for (size_t i = 0; i < len; i++) {
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
        }
        return ss.str();
    }
};

// 静态常量定义
constexpr uint32_t SHA256::K[64];
constexpr uint32_t SHA256::H0_INIT[8];

#endif // SHA256_H
