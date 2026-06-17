/**
 * ============================================================================
 *  区块链 — 完整的区块链实现
 * ============================================================================
 *
 *  【核心原理】
 *  区块链是一个去中心化的、不可篡改的交易账本：
 *
 *  1. 去中心化：没有中央银行，所有节点共同维护一份账本
 *  2. 不可篡改：改变任何历史区块，后续所有区块哈希失效
 *  3. 共识机制：最长链规则 —— 最长的链被认为是合法的
 *  4. 工作量证明：挖矿消耗真实算力，使篡改成本极高
 *
 *  【为什么不可篡改？】
 *  假设攻击者想修改 Block 100 中的交易：
 *
 *  Block 100: hash = 0xABCDEF...
 *    ↓ 改动交易 → hash 变为 0x123456...
 *  Block 101: prevHash = 0xABCDEF... → 失效！需要重算
 *    ↓ 重算 → hash 变化
 *  Block 102: prevHash 失效 → 需要重算
 *    ↓ ... 一直重算到最新区块
 *
 *  攻击者需要重新计算从 Block 100 到最新区块的所有 PoW
 *  而其他矿工同时在延长合法链 → 攻击者几乎不可能追上
 *
 *  【51% 攻击】
 *  如果攻击者拥有全网 >50% 的算力，理论上可以构造更长的链
 *  但成本极其高昂（Bitcoin 全网算力价值数十亿美元）
 *
 * ============================================================================
 */

#ifndef BLOCKCHAIN_H
#define BLOCKCHAIN_H

#include "block.h"
#include "transaction.h"
#include <vector>
#include <map>
#include <set>
#include <iostream>
#include <iomanip>

class Blockchain {
public:
    std::vector<Block> chain;           // 区块链（区块列表）
    int difficulty;                     // 当前挖矿难度
    double miningReward;                // 挖矿奖励（BTC）
    std::vector<Transaction> pendingTxs; // 待确认交易池（mempool）

    // UTXO 集合：记录所有未花费的交易输出
    // key = "txHash:outputIndex"
    struct UTXO {
        double amount;
        std::string address;
        std::string txHash;
        int outputIndex;
    };
    std::map<std::string, UTXO> utxoSet;

    // 创建区块链（包含创世区块）
    Blockchain(int difficulty = 4, double reward = 50.0)
        : difficulty(difficulty), miningReward(reward)
    {
        createGenesisBlock();
    }

    // ========== 创世区块 ==========
    // 区块链的第一个区块，硬编码在代码中
    // Bitcoin 的创世区块由中本聪在 2009 年 1 月 3 日创建
    // 包含信息："The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
    void createGenesisBlock() {
        Transaction genesisTx = CoinbaseTransaction::create("genesis_address", 0);
        Block genesis = Block::create(1, "0000000000000000000000000000000000000000000000000000000000000000",
                                      {genesisTx}, 0);
        genesis.blockHash = genesis.calculateHash();  // 创世区块不需要挖矿

        chain.push_back(genesis);
        std::cout << "[Genesis Block] Created\n";
    }

    // ========== 获取最新区块 ==========
    Block& getLatestBlock() {
        return chain.back();
    }

    // ========== 添加待确认交易 ==========
    bool addTransaction(const Transaction& tx) {
        // 验证交易
        if (!validateTransaction(tx)) {
            std::cout << "[TX] Invalid transaction rejected\n";
            return false;
        }
        pendingTxs.push_back(tx);
        std::cout << "[TX] Added to mempool: " << tx.txHash.substr(0, 16) << "...\n";
        return true;
    }

    // ========== 挖矿（处理待确认交易）==========
    // 矿工的完整流程：
    //   1. 收集 mempool 中的交易
    //   2. 创建 Coinbase 交易（给自己发奖励）
    //   3. 构建区块
    //   4. 不断尝试 nonce，直到找到满足难度的哈希
    //   5. 将区块广播到网络
    //   6. 其他节点验证并接受
    Block* minePendingTransactions(const std::string& minerAddress) {
        std::cout << "\n[Mining] Starting mining...\n";

        // 创建 Coinbase 交易（挖矿奖励）
        Transaction coinbase = CoinbaseTransaction::create(minerAddress, miningReward);

        // 组装区块交易列表
        std::vector<Transaction> blockTxs;
        blockTxs.push_back(coinbase);         // Coinbase 必须是第一笔
        blockTxs.insert(blockTxs.end(),       // 加入待确认交易
                       pendingTxs.begin(), pendingTxs.end());

        // 创建新区块
        Block newBlock = Block::create(
            1,
            getLatestBlock().blockHash,
            blockTxs,
            difficulty
        );

        // 执行工作量证明
        if (newBlock.mineBlock(difficulty)) {
            // 挖矿成功！添加到链上
            chain.push_back(newBlock);

            // 更新 UTXO 集合
            updateUTXOSet(newBlock);

            // 清空 mempool（已确认的交易）
            pendingTxs.clear();

            std::cout << "[Mining] Block #" << chain.size() - 1 << " mined successfully!\n";
            return &chain.back();
        }

        std::cout << "[Mining] Failed to mine block\n";
        return nullptr;
    }

    // ========== 验证区块链完整性 ==========
    // 检查每个区块的：
    //   1. 哈希是否正确
    //   2. prevHash 是否链接到前一区块
    //   3. 哈希是否满足难度要求
    bool isChainValid() const {
        for (size_t i = 1; i < chain.size(); i++) {
            const Block& current = chain[i];
            const Block& previous = chain[i - 1];

            // 验证哈希
            if (current.blockHash != current.calculateHash()) {
                std::cout << "[Validation] Block " << i << " hash mismatch!\n";
                return false;
            }

            // 验证链接
            if (current.header.prevBlockHash != previous.blockHash) {
                std::cout << "[Validation] Block " << i << " prevHash mismatch!\n";
                return false;
            }

            // 验证难度
            if (!current.isValid(difficulty)) {
                std::cout << "[Validation] Block " << i << " doesn't meet difficulty!\n";
                return false;
            }
        }
        return true;
    }

    // ========== 获取地址余额 ==========
    // 余额 = 所有属于该地址的 UTXO 的总和
    double getBalance(const std::string& address) const {
        double balance = 0;
        for (const auto& [key, utxo] : utxoSet) {
            if (utxo.address == address) {
                balance += utxo.amount;
            }
        }
        return balance;
    }

    // ========== 打印区块链状态 ==========
    void printChain() const {
        std::cout << "\n"
                  << "╔══════════════════════════════════════════════════════════╗\n"
                  << "║                  BLOCKCHAIN STATUS                       ║\n"
                  << "╠══════════════════════════════════════════════════════════╣\n"
                  << "║  Chain Length: " << std::setw(5) << chain.size() << " blocks"
                  << "                               ║\n"
                  << "║  Difficulty:   " << std::setw(5) << difficulty
                  << "                                  ║\n"
                  << "║  Reward:       " << std::setw(8) << std::fixed << std::setprecision(1) << miningReward << " BTC"
                  << "                           ║\n"
                  << "║  Pending Txs:  " << std::setw(5) << pendingTxs.size()
                  << "                               ║\n"
                  << "║  Valid:         " << (isChainValid() ? "YES" : "NO ")
                  << "                                 ║\n"
                  << "╚══════════════════════════════════════════════════════════╝\n";

        for (size_t i = 0; i < chain.size(); i++) {
            std::cout << "\n  Block #" << i << ": "
                      << chain[i].blockHash.substr(0, 20) << "... "
                      << "(nonce=" << chain[i].header.nonce << ", "
                      << chain[i].transactions.size() << " txs)";
        }
        std::cout << "\n";
    }

    // 打印 UTXO 集合
    void printUTXOSet() const {
        std::cout << "\n=== UTXO Set (Unspent Transaction Outputs) ===\n";
        if (utxoSet.empty()) {
            std::cout << "  (empty)\n";
            return;
        }
        for (const auto& [key, utxo] : utxoSet) {
            std::cout << "  " << key.substr(0, 20) << "... : "
                      << utxo.amount << " BTC -> "
                      << utxo.address.substr(0, 12) << "...\n";
        }
    }

private:
    // 验证交易
    bool validateTransaction(const Transaction& tx) const {
        // 简化验证：检查输入的 UTXO 是否存在
        for (const auto& input : tx.inputs) {
            std::string key = input.prevTxHash + ":" + std::to_string(input.prevOutIdx);
            if (utxoSet.find(key) == utxoSet.end()) {
                return false;  // 引用的 UTXO 不存在或已花费
            }
        }
        return true;
    }

    // 更新 UTXO 集合
    void updateUTXOSet(const Block& block) {
        for (const auto& tx : block.transactions) {
            // 移除已花费的 UTXO
            for (const auto& input : tx.inputs) {
                if (input.prevOutIdx >= 0) {  // 排除 coinbase
                    std::string key = input.prevTxHash + ":" + std::to_string(input.prevOutIdx);
                    utxoSet.erase(key);
                }
            }

            // 添加新的 UTXO
            for (size_t i = 0; i < tx.outputs.size(); i++) {
                std::string key = tx.txHash + ":" + std::to_string(i);
                utxoSet[key] = UTXO{
                    tx.outputs[i].amount,
                    tx.outputs[i].toAddress,
                    tx.txHash,
                    (int)i
                };
            }
        }
    }
};

#endif // BLOCKCHAIN_H
