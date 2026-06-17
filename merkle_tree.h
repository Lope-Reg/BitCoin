/**
 * ============================================================================
 *  Merkle Tree（默克尔树）— 交易的高效验证结构
 * ============================================================================
 *
 *  【原理说明】
 *  Merkle Tree 是一种二叉哈希树，Bitcoin 用它来高效验证交易。
 *
 *  结构示意（4 笔交易）：
 *
 *              Merkle Root (根哈希)
 *              /              \
 *        Hash(AB)           Hash(CD)
 *        /      \           /      \
 *    Hash(A)  Hash(B)  Hash(C)  Hash(D)
 *      |        |        |        |
 *     TX_A     TX_B     TX_C     TX_D
 *
 *  优势：
 *    1. 高效验证：只需 O(log n) 个哈希就能证明某笔交易在区块中
 *    2. 防篡改：改变任何一笔交易，根哈希都会变
 *    3. SPV 支持：轻节点只需下载区块头 + Merkle 路径即可验证
 *
 *  Bitcoin 中的应用：
 *    - 区块头只存储 Merkle Root（32 字节），而非所有交易
 *    - SPV（简化支付验证）钱包用 Merkle Proof 验证交易
 *    - 隔离见证（SegWit）也基于 Merkle Tree
 *
 * ============================================================================
 */

#ifndef MERKLE_TREE_H
#define MERKLE_TREE_H

#include "sha256.h"
#include "transaction.h"
#include <vector>
#include <string>
#include <queue>
#include <iostream>

class MerkleTree {
public:
    // Merkle 根哈希
    std::string rootHash;

    // 构造函数：从交易列表构建 Merkle Tree
    MerkleTree(const std::vector<Transaction>& transactions) {
        if (transactions.empty()) {
            rootHash = SHA256::hash("");
            return;
        }

        // 步骤 1：收集所有叶子节点（交易哈希）
        std::vector<std::string> leaves;
        for (const auto& tx : transactions) {
            leaves.push_back(tx.txHash);
        }

        // 步骤 2：自底向上构建树
        // 如果叶子数是奇数，复制最后一个（Bitcoin 的做法）
        while (leaves.size() > 1) {
            // 奇数个节点时，复制最后一个
            if (leaves.size() % 2 != 0) {
                leaves.push_back(leaves.back());
            }

            std::vector<std::string> parents;
            for (size_t i = 0; i < leaves.size(); i += 2) {
                // 将两个相邻的哈希拼接后再哈希
                // 注意：Bitcoin 使用 SHA256d = SHA256(SHA256(data))
                std::string combined = leaves[i] + leaves[i + 1];
                parents.push_back(SHA256::doubleHash(combined));
            }
            leaves = parents;
        }

        rootHash = leaves[0];
    }

    // ========== Merkle Proof（默克尔证明）==========
    // 证明某笔交易确实在区块中
    // 只需要 O(log n) 个哈希值

    struct MerkleProof {
        std::string txHash;                      // 要验证的交易哈希
        std::vector<std::pair<std::string, bool>> siblings;  // (兄弟哈希, 是否在左边)
        std::string expectedRoot;                // 期望的根哈希

        // 验证 Merkle Proof
        bool verify() const {
            std::string current = txHash;

            for (const auto& [sibling, isLeft] : siblings) {
                if (isLeft) {
                    // 兄弟在左边：Hash(sibling + current)
                    current = SHA256::doubleHash(sibling + current);
                } else {
                    // 兄弟在右边：Hash(current + sibling)
                    current = SHA256::doubleHash(current + sibling);
                }
            }

            return current == expectedRoot;
        }
    };

    // 生成 Merkle Proof
    static MerkleProof generateProof(
        const std::vector<Transaction>& transactions,
        size_t targetIndex)
    {
        MerkleProof proof;
        proof.txHash = transactions[targetIndex].txHash;

        // 构建所有层
        std::vector<std::vector<std::string>> levels;

        // 叶子层
        std::vector<std::string> leaves;
        for (const auto& tx : transactions) {
            leaves.push_back(tx.txHash);
        }
        if (leaves.size() % 2 != 0) {
            leaves.push_back(leaves.back());
        }
        levels.push_back(leaves);

        // 逐层向上
        while (levels.back().size() > 1) {
            const auto& prev = levels.back();
            std::vector<std::string> current;
            for (size_t i = 0; i < prev.size(); i += 2) {
                std::string combined = prev[i] + prev[i + 1];
                current.push_back(SHA256::doubleHash(combined));
            }
            if (current.size() % 2 != 0 && current.size() > 1) {
                current.push_back(current.back());
            }
            levels.push_back(current);
        }

        // 收集证明路径
        size_t idx = targetIndex;
        for (size_t level = 0; level < levels.size() - 1; level++) {
            size_t siblingIdx;
            bool siblingIsLeft;
            if (idx % 2 == 0) {
                siblingIdx = idx + 1;
                siblingIsLeft = false;  // 兄弟在右边
            } else {
                siblingIdx = idx - 1;
                siblingIsLeft = true;   // 兄弟在左边
            }
            // 边界检查
            if (siblingIdx >= levels[level].size()) {
                siblingIdx = levels[level].size() - 1;
            }
            proof.siblings.push_back({levels[level][siblingIdx], siblingIsLeft});
            idx /= 2;
        }

        proof.expectedRoot = levels.back()[0];
        return proof;
    }

    // 打印 Merkle Tree 结构
    void printTree(const std::vector<Transaction>& transactions) const {
        std::cout << "\n=== Merkle Tree ===\n";
        std::cout << "Root: " << rootHash.substr(0, 16) << "...\n";
        std::cout << "Leaves (" << transactions.size() << " transactions):\n";
        for (size_t i = 0; i < transactions.size(); i++) {
            std::cout << "  [" << i << "] " << transactions[i].txHash.substr(0, 16) << "...\n";
        }
    }
};

#endif // MERKLE_TREE_H
