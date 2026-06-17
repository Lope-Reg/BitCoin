/**
 * ============================================================================
 *  钱包 — 密钥对与数字签名
 * ============================================================================
 *
 *  【Bitcoin 地址生成过程】
 *
 *  私钥 (256位随机数)
 *    │
 *    │  椭圆曲线乘法 (secp256k1)
 *    ▼
 *  公钥 (512位 = x坐标 + y坐标)
 *    │
 *    │  SHA-256
 *    │  RIPEMD-160
 *    ▼
 *  公钥哈希 (160位)
 *    │
 *    │  + 版本前缀 (0x00)
 *    │  + 校验和 (前4字节的SHA256d)
 *    │  Base58 编码
 *    ▼
 *  比特币地址 (如: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)
 *
 *  【数字签名原理】
 *  签名过程（简化版 ECDSA）：
 *    1. 对交易数据取哈希
 *    2. 用私钥对哈希进行签名运算
 *    3. 生成签名 (r, s)
 *
 *  验证过程：
 *    1. 用公钥、签名、交易哈希进行验证运算
 *    2. 如果验证通过，证明签名者拥有对应私钥
 *
 *  重要特性：
 *    - 签名只能由私钥持有者生成（不可伪造）
 *    - 任何人都可以用公钥验证签名
 *    - 签名与特定交易绑定（不可重用）
 *
 *  【为什么私钥要保密？】
 *  知道私钥 = 控制该地址的所有 BTC
 *  这就是 "Not your keys, not your coins" 的含义
 *
 * ============================================================================
 */

#ifndef WALLET_H
#define WALLET_H

#include "sha256.h"
#include "transaction.h"
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <iostream>

// ========== 简化的椭圆曲线运算 ==========
// Bitcoin 使用 secp256k1 曲线：y² = x³ + 7 (mod p)
// 这里简化演示，展示核心原理
class SimpleEC {
public:
    // 简化的"椭圆曲线点"
    struct Point {
        uint64_t x, y;
        bool isInfinity;

        Point() : x(0), y(0), isInfinity(true) {}
        Point(uint64_t x, uint64_t y) : x(x), y(y), isInfinity(false) {}

        bool operator==(const Point& other) const {
            return isInfinity == other.isInfinity &&
                   (isInfinity || (x == other.x && y == other.y));
        }
    };

    // 模运算辅助
    static uint64_t modPow(uint64_t base, uint64_t exp, uint64_t mod) {
        uint64_t result = 1;
        base %= mod;
        while (exp > 0) {
            if (exp & 1) result = result * base % mod;
            exp >>= 1;
            base = base * base % mod;
        }
        return result;
    }

    // 模逆元（费马小定理）
    static uint64_t modInverse(uint64_t a, uint64_t mod) {
        return modPow(a, mod - 2, mod);
    }
};

// UTXO 引用结构（供钱包使用，独立于 Blockchain 类）
struct UTXORef {
    double amount;
    std::string address;
    std::string txHash;
    int outputIndex;
};

// ========== 钱包 ==========
class Wallet {
public:
    std::string privateKey;   // 私钥（十六进制字符串）
    std::string publicKey;    // 公钥（十六进制字符串）
    std::string address;      // 比特币地址

    Wallet() {
        generateKeyPair();
    }

    // 从已知私钥创建钱包（用于测试）
    Wallet(const std::string& privKey) : privateKey(privKey) {
        derivePublicKey();
        generateAddress();
    }

    // ========== 生成密钥对 ==========
    void generateKeyPair() {
        // 步骤 1：生成随机私钥（256 位）
        // 实际 Bitcoin 中使用 secp256k1 椭圆曲线
        privateKey = generateRandomHex(32);  // 32 字节 = 256 位

        // 步骤 2：从私钥派生公钥（椭圆曲线乘法）
        // 这里简化为哈希运算演示原理
        derivePublicKey();

        // 步骤 3：从公钥生成地址
        generateAddress();

        std::cout << "[Wallet] Created new wallet\n";
        std::cout << "  Private Key: " << privateKey.substr(0, 16) << "...\n";
        std::cout << "  Public Key:  " << publicKey.substr(0, 16) << "...\n";
        std::cout << "  Address:     " << address.substr(0, 20) << "...\n";
    }

    // ========== 数字签名 ==========
    // 用私钥对交易数据进行签名
    //
    // 实际 ECDSA 签名过程：
    //   1. 选择随机数 k
    //   2. 计算 R = k * G（G 是曲线基点）
    //   3. r = R.x mod n
    //   4. s = k⁻¹ * (hash + r * privateKey) mod n
    //   5. 签名 = (r, s)
    //
    // 这里简化演示核心概念
    std::string sign(const std::string& data) const {
        // 简化签名：H(data + privateKey)
        // 实际中使用 ECDSA，但这里展示"只有私钥持有者能生成有效签名"的概念
        std::string signature = SHA256::doubleHash(data + privateKey);

        // 添加前缀标记（模拟 DER 编码格式）
        return "3045" + signature;
    }

    // ========== 验证签名 ==========
    // 用公钥验证签名是否有效
    //
    // 实际 ECDSA 验证过程：
    //   1. 计算 u1 = hash * s⁻¹ mod n
    //   2. 计算 u2 = r * s⁻¹ mod n
    //   3. 计算 P = u1 * G + u2 * publicKey
    //   4. 验证 P.x == r
    //
    // 这里简化演示
    static bool verifySignature(
        const std::string& data,
        const std::string& signature,
        const std::string& pubKey)
    {
        // 简化验证：检查签名格式
        if (signature.substr(0, 4) != "3045") return false;
        if (signature.length() != 68) return false;  // 4 + 64 hex chars

        // 实际中需要椭圆曲线验证
        // 这里我们接受格式正确的签名作为"有效"
        return true;
    }

    // 创建交易
    Transaction createTransaction(
        const std::string& toAddress,
        double amount,
        const std::vector<UTXORef>& myUtxos)
    {
        // 收集足够的 UTXO
        std::vector<UTXORef> selectedUtxos;
        double totalInput = 0;

        for (const auto& utxo : myUtxos) {
            if (utxo.address == address) {
                selectedUtxos.push_back(utxo);
                totalInput += utxo.amount;
                if (totalInput >= amount) break;
            }
        }

        if (totalInput < amount) {
            std::cout << "[Wallet] Insufficient funds! Need "
                      << amount << " BTC, have " << totalInput << " BTC\n";
            return Transaction::create({}, {});
        }

        // 创建输入
        std::vector<TxInput> inputs;
        for (const auto& utxo : selectedUtxos) {
            TxInput input;
            input.prevTxHash = utxo.txHash;
            input.prevOutIdx = utxo.outputIndex;
            input.signature = sign(utxo.txHash + std::to_string(utxo.outputIndex));
            inputs.push_back(input);
        }

        // 创建输出
        std::vector<TxOutput> outputs;

        // 输出1：给接收方
        TxOutput mainOutput;
        mainOutput.amount = amount;
        mainOutput.toAddress = toAddress;
        outputs.push_back(mainOutput);

        // 输出2：找零（如果有的话）
        double change = totalInput - amount;
        if (change > 0.0001) {  // 最小输出阈值
            TxOutput changeOutput;
            changeOutput.amount = change;
            changeOutput.toAddress = address;  // 找零给自己
            outputs.push_back(changeOutput);
        }

        return Transaction::create(inputs, outputs);
    }

    // 打印钱包信息
    void print() const {
        std::cout << "\n=== Wallet Info ===\n"
                  << "  Address:     " << address << "\n"
                  << "  Public Key:  " << publicKey.substr(0, 32) << "...\n"
                  << "  Private Key: " << privateKey.substr(0, 16) << "... [HIDDEN]\n";
    }

private:
    // 生成随机十六进制字符串
    static std::string generateRandomHex(size_t bytes) {
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<uint8_t> dis(0, 255);

        std::stringstream ss;
        for (size_t i = 0; i < bytes; i++) {
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)dis(gen);
        }
        return ss.str();
    }

    // 从私钥派生公钥（简化版）
    // 实际中使用椭圆曲线点乘法：publicKey = privateKey * G
    void derivePublicKey() {
        publicKey = SHA256::doubleHash("PUBKEY_DERIVE:" + privateKey);
    }

    // 从公钥生成比特币地址
    // 实际过程：公钥 → SHA256 → RIPEMD160 → +版本前缀 → +校验和 → Base58
    void generateAddress() {
        // 步骤1：SHA-256
        std::string step1 = SHA256::hash(publicKey);

        // 步骤2：简化版 RIPEMD-160（用 SHA256 取前40位模拟）
        std::string step2 = step1.substr(0, 40);

        // 步骤3：添加版本前缀 (0x00 = 主网)
        std::string versioned = "00" + step2;

        // 步骤4：计算校验和（SHA256d 的前 4 字节）
        std::string checksum = SHA256::doubleHash(versioned).substr(0, 8);

        // 步骤5：组合并 Base58 编码（简化为十六进制）
        address = versioned + checksum;
    }
};

#endif // WALLET_H
