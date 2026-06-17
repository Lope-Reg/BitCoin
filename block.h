/**
 * ============================================================================
 *  区块结构 — Blockchain 的基本单元
 * ============================================================================
 *
 *  【区块结构】
 *  每个区块由两部分组成：
 *
 *  ┌─────────────────────────────────────────┐
 *  │              区块头 (Block Header)       │
 *  │  ┌─────────────────────────────────┐    │
 *  │  │ version      - 版本号           │    │
 *  │  │ prevHash     - 前一区块哈希     │    │  ← 形成链的关键！
 *  │  │ merkleRoot   - Merkle 根哈希    │    │  ← 所有交易的指纹
 *  │  │ timestamp    - 时间戳           │    │
 *  │  │ difficulty   - 难度目标         │    │  ← 挖矿难度
 *  │  │ nonce        - 随机数           │    │  ← 矿工要找的值
 *  │  └─────────────────────────────────┘    │
 *  ├─────────────────────────────────────────┤
 *  │              交易列表 (Transactions)     │
 *  │  ┌─────────────────────────────────┐    │
 *  │  │ TX 0: Coinbase (挖矿奖励)      │    │
 *  │  │ TX 1: Alice → Bob              │    │
 *  │  │ TX 2: Charlie → Dave           │    │
 *  │  │ ...                            │    │
 *  │  └─────────────────────────────────┘    │
 *  └─────────────────────────────────────────┘
 *
 *  【区块如何链接】
 *  Block N-1                    Block N                    Block N+1
 *  ┌──────────┐               ┌──────────┐               ┌──────────┐
 *  │ hash: 0x │◄── prevHash ──│ hash: 0x │◄── prevHash ──│ hash: 0x │
 *  │ ...      │               │ ...      │               │ ...      │
 *  └──────────┘               └──────────┘               └──────────┘
 *
 *  改变任何一个区块，其哈希变化 → 后续所有区块的 prevHash 失效 → 链断裂
 *
 * ============================================================================
 */

#ifndef BLOCK_H
#define BLOCK_H

#include "sha256.h"
#include "transaction.h"
#include "merkle_tree.h"
#include <string>
#include <vector>
#include <sstream>
#include <ctime>

// ========== 区块头 ==========
struct BlockHeader {
    int version;               // 版本号
    std::string prevBlockHash; // 前一区块的哈希（链式结构的关键）
    std::string merkleRoot;    // Merkle 根哈希（所有交易的摘要）
    uint64_t timestamp;        // 区块创建时间
    int bits;                  // 难度目标（编码格式）
    uint64_t nonce;            // 随机数（矿工不断修改这个值来寻找合法哈希）

    // 序列化区块头（用于计算哈希）
    std::string serialize() const {
        std::stringstream ss;
        ss << version << prevBlockHash << merkleRoot << timestamp << bits << nonce;
        return ss.str();
    }
};

// ========== 区块 ==========
class Block {
public:
    BlockHeader header;
    std::vector<Transaction> transactions;  // 区块包含的交易
    std::string blockHash;                   // 区块哈希（区块头的 SHA-256d）

    // 创建新区块
    static Block create(
        int version,
        const std::string& prevBlockHash,
        const std::vector<Transaction>& txs,
        int difficulty)
    {
        Block block;
        block.header.version = version;
        block.header.prevBlockHash = prevBlockHash;
        block.header.timestamp = std::time(nullptr);
        block.header.bits = difficulty;
        block.header.nonce = 0;
        block.transactions = txs;

        // 计算 Merkle Root
        MerkleTree merkle(txs);
        block.header.merkleRoot = merkle.rootHash;

        // 初始哈希（尚未挖矿）
        block.blockHash = block.calculateHash();

        return block;
    }

    // 计算区块哈希
    // Bitcoin 使用 SHA256d = SHA256(SHA256(block_header))
    std::string calculateHash() const {
        return SHA256::doubleHash(header.serialize());
    }

    // ========== 工作量证明（Proof of Work）==========
    // 矿工不断修改 nonce，直到区块哈希满足难度要求
    //
    // 难度要求：哈希值必须以 N 个前导零开头
    // 例如 difficulty=4 → 哈希必须以 "0000" 开头
    //
    // 这就像抛硬币：
    //   - difficulty=1 → 1/16 的概率（前4位为0）
    //   - difficulty=4 → 1/65536 的概率
    //   - difficulty=6 → 1/16777216 的概率
    //
    // 矿工的唯一策略：不断尝试不同的 nonce（暴力搜索）
    bool mineBlock(int difficulty) {
        // 构造目标前缀：difficulty 个 '0'
        std::string target(difficulty, '0');

        std::cout << "  Mining block (difficulty=" << difficulty << ")...\n";
        uint64_t startNonce = 0;

        while (true) {
            header.nonce = startNonce;
            blockHash = calculateHash();

            // 检查哈希是否满足难度要求
            if (blockHash.substr(0, difficulty) == target) {
                std::cout << "  Found valid nonce: " << startNonce << "\n";
                std::cout << "  Block hash: " << blockHash << "\n";
                return true;
            }

            startNonce++;

            // 防止无限循环（实际 Bitcoin 中 nonce 空间为 2^32）
            // 如果 nonce 用完，矿工会修改 coinbase 交易的额外数据
            if (startNonce > 10000000) {
                std::cout << "  Mining timeout after " << startNonce << " attempts\n";
                return false;
            }
        }
    }

    // 验证区块哈希是否满足难度要求
    bool isValid(int difficulty) const {
        std::string target(difficulty, '0');
        return blockHash.substr(0, difficulty) == target;
    }

    // 打印区块信息
    void print() const {
        std::cout << "\n╔══════════════════════════════════════════════╗\n";
        std::cout << "║  Block #" << (header.prevBlockHash == "0" ? "0 (Genesis)" : "?") << "\n";
        std::cout << "╠══════════════════════════════════════════════╣\n";
        std::cout << "║  Hash:     " << blockHash.substr(0, 32) << "...\n";
        std::cout << "║  PrevHash: " << header.prevBlockHash.substr(0, 32) << "...\n";
        std::cout << "║  Merkle:   " << header.merkleRoot.substr(0, 32) << "...\n";
        std::cout << "║  Nonce:    " << header.nonce << "\n";
        std::cout << "║  Time:     " << header.timestamp << "\n";
        std::cout << "║  TxCount:  " << transactions.size() << "\n";
        std::cout << "╚══════════════════════════════════════════════╝\n";
    }
};

#endif // BLOCK_H
