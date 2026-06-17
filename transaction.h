/**
 * ============================================================================
 *  交易模型 — UTXO（未花费交易输出）模型
 * ============================================================================
 *
 *  【核心概念】
 *  Bitcoin 不使用"账户余额"模型，而是使用 UTXO 模型：
 *
 *  传统银行：  账户A = 100元, 转50元给B → 账户A = 50元, 账户B = 50元
 *
 *  Bitcoin：   没有"账户"概念！只有"交易输出"
 *              交易1：产生 UTXO_A = 10 BTC（属于 Alice 的地址）
 *              交易2：Alice 花费 UTXO_A，产生：
 *                  - UTXO_B = 5 BTC（给 Bob）
 *                  - UTXO_C = 4.99 BTC（找零给 Alice）
 *                  - 0.01 BTC = 矿工手续费
 *
 *  就像现金一样：
 *    - 你有一张 100 元钞票（UTXO）
 *    - 买 30 元的东西，你给 100 元，收到 70 元找零
 *    - 你的"余额"是你钱包里所有钞票的总和
 *
 *  交易结构：
 *    输入（Inputs）：引用之前交易的输出（证明你有权花费）
 *    输出（Outputs）：新的 UTXO，指定接收地址和金额
 *
 * ============================================================================
 */

#ifndef TRANSACTION_H
#define TRANSACTION_H

#include "sha256.h"
#include <string>
#include <vector>
#include <sstream>
#include <ctime>

// ========== 交易输出 ==========
// 一个 UTXO（Unspent Transaction Output）
struct TxOutput {
    double amount;           // 金额（BTC）
    std::string toAddress;   // 接收地址（公钥哈希）

    std::string toString() const {
        std::stringstream ss;
        ss << amount << "BTC->" << toAddress.substr(0, 8) << "...";
        return ss.str();
    }
};

// ========== 交易输入 ==========
// 引用之前交易的某个输出，证明你有权花费
struct TxInput {
    std::string prevTxHash;  // 引用的交易的哈希
    int         prevOutIdx;  // 引用该交易的第几个输出
    std::string signature;   // 签名（证明你是这个 UTXO 的所有者）

    std::string toString() const {
        std::stringstream ss;
        ss << prevTxHash.substr(0, 8) << "...[" << prevOutIdx << "]";
        return ss.str();
    }
};

// ========== 交易 ==========
class Transaction {
public:
    std::vector<TxInput>  inputs;   // 输入列表
    std::vector<TxOutput> outputs;  // 输出列表
    uint64_t timestamp;             // 时间戳
    std::string txHash;             // 交易哈希（交易的唯一ID）

    // 创建新交易
    static Transaction create(
        const std::vector<TxInput>& inputs,
        const std::vector<TxOutput>& outputs)
    {
        Transaction tx;
        tx.inputs = inputs;
        tx.outputs = outputs;
        tx.timestamp = std::time(nullptr);
        tx.txHash = tx.calculateHash();
        return tx;
    }

    // 计算交易哈希
    // 将所有输入和输出序列化后取 SHA-256
    std::string calculateHash() const {
        std::stringstream ss;
        ss << timestamp;
        for (const auto& in : inputs) {
            ss << in.prevTxHash << in.prevOutIdx << in.signature;
        }
        for (const auto& out : outputs) {
            ss << out.amount << out.toAddress;
        }
        return SHA256::hash(ss.str());
    }

    // 获取交易摘要（用于显示）
    std::string toString() const {
        std::stringstream ss;
        ss << "=== TX: " << txHash.substr(0, 16) << "... ===\n";
        ss << "  Inputs (" << inputs.size() << "):\n";
        for (const auto& in : inputs) {
            ss << "    <- " << in.toString() << "\n";
        }
        ss << "  Outputs (" << outputs.size() << "):\n";
        for (const auto& out : outputs) {
            ss << "    -> " << out.toString() << "\n";
        }
        return ss.str();
    }

    // 计算交易总输出金额
    double totalOutput() const {
        double total = 0;
        for (const auto& out : outputs) {
            total += out.amount;
        }
        return total;
    }
};

// ========== Coinbase 交易 ==========
// 每个区块的第一笔交易，没有输入（凭空创造 BTC）
// 这就是"挖矿奖励"的来源！
class CoinbaseTransaction {
public:
    static Transaction create(const std::string& minerAddress, double reward) {
        // Coinbase 交易：无输入，只有一个输出（矿工奖励）
        TxInput coinbase;
        coinbase.prevTxHash = "0000000000000000000000000000000000000000000000000000000000000000";
        coinbase.prevOutIdx = -1;  // -1 表示 coinbase
        coinbase.signature = "COINBASE_REWARD";

        TxOutput reward_output;
        reward_output.amount = reward;
        reward_output.toAddress = minerAddress;

        return Transaction::create({coinbase}, {reward_output});
    }
};

#endif // TRANSACTION_H
