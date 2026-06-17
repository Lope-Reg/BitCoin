/**
 * ============================================================================
 *  Bitcoin 原理教学演示
 * ============================================================================
 *
 *  本程序从零实现 Bitcoin 的核心概念，帮助你深入理解：
 *
 *  1. SHA-256       — 加密哈希函数（一切的基础）
 *  2. 区块          — 数据容器（交易 + 头信息）
 *  3. 区块链        — 区块的链式结构（不可篡改的账本）
 *  4. 工作量证明    — 挖矿机制（共识与安全）
 *  5. Merkle Tree   — 交易的高效验证结构
 *  6. UTXO 模型     — 比特币的"账户"系统
 *  7. 交易          — 资金转移的基本单位
 *  8. 钱包          — 密钥对与数字签名
 *  9. 51% 攻击演示  — 为什么算力即安全
 *
 *  编译：g++ -std=c++17 -O2 -o bitcoin_demo main.cpp
 *  运行：./bitcoin_demo
 *
 * ============================================================================
 */

#include <iostream>
#include <iomanip>
#include <vector>
#include <string>
#include <thread>
#include <chrono>

// 引入所有模块
#include "sha256.h"
#include "transaction.h"
#include "merkle_tree.h"
#include "block.h"
#include "blockchain.h"
#include "wallet.h"

using namespace std;

// 辅助函数：分隔线
void separator(const string& title = "") {
    cout << "\n" << string(70, '=') << "\n";
    if (!title.empty()) {
        cout << "  " << title << "\n";
        cout << string(70, '=') << "\n";
    }
}

void pause_demo() {
    cout << "\n[按 Enter 继续...]";
    cin.get();
}

// ============================================================================
//  演示 1：SHA-256 哈希函数
// ============================================================================
void demo_sha256() {
    separator("演示 1：SHA-256 哈希函数 — 一切的基础");

    cout << R"(
  SHA-256 是 Bitcoin 的基石。它将任意输入转换为 256 位哈希值。

  关键特性：
    1. 确定性：相同输入 → 相同输出
    2. 雪崩效应：输入改变 1 位 → 输出完全不同
    3. 单向性：无法从哈希反推输入
    4. 抗碰撞：极难找到两个相同输出的不同输入
)";

    // 示例 1：基本哈希
    cout << "  示例 1：基本哈希\n";
    string msg1 = "Hello, Bitcoin!";
    cout << "    输入: \"" << msg1 << "\"\n";
    cout << "    SHA-256: " << SHA256::hash(msg1) << "\n\n";

    // 示例 2：雪崩效应
    cout << "  示例 2：雪崩效应（输入只差 1 位）\n";
    string msg2a = "Hello, Bitcoin!";
    string msg2b = "Hello, bitcoin!";  // B→b
    string hash2a = SHA256::hash(msg2a);
    string hash2b = SHA256::hash(msg2b);
    cout << "    \"" << msg2a << "\" → " << hash2a << "\n";
    cout << "    \"" << msg2b << "\" → " << hash2b << "\n";

    // 数一下有多少位不同
    int diffBits = 0;
    for (size_t i = 0; i < hash2a.length(); i++) {
        int a = stoi(hash2a.substr(i, 1), nullptr, 16);
        int b = stoi(hash2b.substr(i, 1), nullptr, 16);
        int xor_val = a ^ b;
        while (xor_val) { diffBits += xor_val & 1; xor_val >>= 1; }
    }
    cout << "    不同位数: " << diffBits << "/256 (理想值 ≈ 128)\n\n";

    // 示例 3：双哈希（Bitcoin 常用）
    cout << "  示例 3：SHA256d = SHA256(SHA256(data))\n";
    cout << "    Bitcoin 中很多地方使用双哈希：\n";
    cout << "    区块哈希、交易ID、校验和等\n";
    string msg3 = "Bitcoin transaction data";
    cout << "    输入: \"" << msg3 << "\"\n";
    cout << "    SHA-256:  " << SHA256::hash(msg3) << "\n";
    cout << "    SHA256d:  " << SHA256::doubleHash(msg3) << "\n";

    // 示例 4：挖矿模拟（找前导零）
    cout << "\n  示例 4：哈希碰撞搜索（挖矿的基础）\n";
    cout << "    目标：找到使 SHA-256 以 '0000' 开头的输入\n";
    for (int zeros = 1; zeros <= 5; zeros++) {
        string target(zeros, '0');
        int attempts = 0;
        string found;
        while (true) {
            string input = "nonce_" + to_string(attempts);
            string hash = SHA256::hash(input);
            if (hash.substr(0, zeros) == target) {
                found = hash;
                break;
            }
            attempts++;
        }
        cout << "    " << zeros << " 个前导零: 尝试 " << setw(7) << attempts
             << " 次, hash=" << found.substr(0, 20) << "...\n";
    }
}

// ============================================================================
//  演示 2：交易与 UTXO 模型
// ============================================================================
void demo_transaction() {
    separator("演示 2：交易与 UTXO 模型");

    cout << R"(
  Bitcoin 不使用"账户余额"，而是使用 UTXO（未花费交易输出）模型。

  传统银行：
    账户A=100元 → 转50元给B → 账户A=50元, 账户B=50元

  Bitcoin：
    没有"账户"！只有"交易输出"（像现金钞票）
    UTXO_A = 10 BTC（Alice 的一张"钞票"）
    Alice 花费 UTXO_A，产生：
      - UTXO_B = 5 BTC（给 Bob）
      - UTXO_C = 4.99 BTC（找零给 Alice）
      - 0.01 BTC = 矿工手续费

  就像用 100 元买 30 元的东西：给 100 元，收到 70 元找零
)";

    // 创建钱包
    Wallet alice("alice_private_key_0001");
    Wallet bob("bob_private_key_000002");

    cout << "  Alice 的地址: " << alice.address.substr(0, 20) << "...\n";
    cout << "  Bob 的地址:   " << bob.address.substr(0, 20) << "...\n";

    // 模拟 Coinbase 交易：给 Alice 10 BTC
    cout << "\n  [Step 1] Coinbase 交易：挖矿奖励给 Alice 10 BTC\n";
    Transaction coinbase = CoinbaseTransaction::create(alice.address, 10.0);
    cout << "  TX Hash: " << coinbase.txHash.substr(0, 20) << "...\n";
    cout << "  输出: 10 BTC → Alice\n";

    // Alice 转 3 BTC 给 Bob
    cout << "\n  [Step 2] Alice 转 3 BTC 给 Bob\n";
    vector<UTXORef> aliceUtxos = {
        {10.0, alice.address, coinbase.txHash, 0}
    };
    Transaction tx1 = alice.createTransaction(bob.address, 3.0, aliceUtxos);
    cout << "  TX Hash: " << tx1.txHash.substr(0, 20) << "...\n";
    cout << "  " << tx1.toString();
}

// ============================================================================
//  演示 3：Merkle Tree
// ============================================================================
void demo_merkle_tree() {
    separator("演示 3：Merkle Tree — 交易的高效验证");

    cout << R"(
  Merkle Tree 是一种二叉哈希树，Bitcoin 用它来高效验证交易。

  结构（4 笔交易）：
                Merkle Root
               /           \
         Hash(AB)        Hash(CD)
         /     \          /     \
     Hash(A) Hash(B)  Hash(C) Hash(D)
       |       |        |       |
      TX_A    TX_B    TX_C    TX_D

  优势：
    1. 高效验证：O(log n) 个哈希即可证明交易存在
    2. 防篡改：改任何交易 → 根哈希变
    3. SPV 支持：轻节点只需区块头 + Merkle 路径
)";

    // 创建测试交易
    vector<Transaction> txs;
    for (int i = 0; i < 4; i++) {
        string data = "Transaction_" + to_string(i) + "_data";
        TxInput input;
        input.prevTxHash = SHA256::hash("prev_" + to_string(i));
        input.prevOutIdx = 0;
        input.signature = "sig_" + to_string(i);

        TxOutput output;
        output.amount = (i + 1) * 1.5;
        output.toAddress = SHA256::hash("addr_" + to_string(i)).substr(0, 40);

        txs.push_back(Transaction::create({input}, {output}));
    }

    // 构建 Merkle Tree
    MerkleTree merkle(txs);
    merkle.printTree(txs);

    // 生成并验证 Merkle Proof
    cout << "\n  Merkle Proof（证明 TX[2] 确实在区块中）：\n";
    auto proof = MerkleTree::generateProof(txs, 2);
    cout << "  目标交易: " << proof.txHash.substr(0, 20) << "...\n";
    cout << "  证明路径: " << proof.siblings.size() << " 个兄弟哈希\n";
    for (size_t i = 0; i < proof.siblings.size(); i++) {
        cout << "    Layer " << i << ": " << proof.siblings[i].first.substr(0, 20)
             << "... (" << (proof.siblings[i].second ? "左" : "右") << "兄弟)\n";
    }
    cout << "  验证结果: " << (proof.verify() ? "✓ 有效" : "✗ 无效") << "\n";
}

// ============================================================================
//  演示 4：工作量证明与挖矿
// ============================================================================
void demo_proof_of_work() {
    separator("演示 4：工作量证明（Proof of Work）— 挖矿机制");

    cout << R"(
  工作量证明是 Bitcoin 的核心创新：

  问题：在去中心化网络中，如何达成共识？
  答案：消耗真实算力（电力），使作恶成本极高。

  挖矿过程：
    1. 收集交易，构建候选区块
    2. 不断修改 nonce，计算区块哈希
    3. 找到哈希以 N 个零开头的 nonce → 挖矿成功！
    4. 广播区块，其他节点验证后接受

  难度调整：
    - Bitcoin 每 2016 个区块调整一次难度
    - 目标：平均每 10 分钟产出一个区块
    - 算力增加 → 难度增加 → 出块时间保持 10 分钟

  安全性：
    - 改变历史区块 → 需要重算所有后续 PoW
    - 诚实链持续增长 → 攻击者永远追不上
    - 51% 攻击成本：数十亿美元的硬件 + 电力
)";

    // 不同难度的挖矿演示
    cout << "  不同难度的挖矿对比：\n\n";

    vector<Transaction> emptyTxs;
    Transaction coinbase = CoinbaseTransaction::create("miner_addr", 50.0);
    vector<Transaction> txs = {coinbase};

    for (int diff = 1; diff <= 5; diff++) {
        Block block = Block::create(1, SHA256::hash("prev_block"), txs, diff);

        auto start = chrono::high_resolution_clock::now();
        block.mineBlock(diff);
        auto end = chrono::high_resolution_clock::now();

        auto duration = chrono::duration_cast<chrono::milliseconds>(end - start).count();
        cout << "  耗时: " << duration << " ms\n";
        cout << "  Nonce: " << block.header.nonce << "\n\n";
    }
}

// ============================================================================
//  演示 5：完整区块链
// ============================================================================
void demo_blockchain() {
    separator("演示 5：完整区块链 — 从创世区块到交易验证");

    cout << R"(
  现在将所有组件组合成一个完整的区块链：

  1. 创建区块链（含创世区块）
  2. 挖矿获得奖励
  3. 进行交易
  4. 验证区块链完整性
  5. 查看 UTXO 集合
)";

    // 创建区块链（难度=4，奖励=50 BTC）
    cout << "\n  [Step 1] 创建区块链\n";
    Blockchain bc(4, 50.0);

    // 创建钱包
    Wallet miner("miner_secret_key_001");
    Wallet alice("alice_secret_key_002");
    Wallet bob("bob_secret_key_0003");

    cout << "\n  矿工地址: " << miner.address.substr(0, 20) << "...\n";
    cout << "  Alice 地址: " << alice.address.substr(0, 20) << "...\n";
    cout << "  Bob 地址:   " << bob.address.substr(0, 20) << "...\n";

    // 挖矿 Block #1：矿工获得 50 BTC
    cout << "\n  [Step 2] 矿工挖矿 Block #1（获得 50 BTC 奖励）\n";
    Block* block1 = bc.minePendingTransactions(miner.address);
    if (block1) block1->print();

    // 矿工转 10 BTC 给 Alice
    cout << "\n  [Step 3] 矿工转 10 BTC 给 Alice\n";
    vector<UTXORef> minerUtxos;
    for (const auto& [key, utxo] : bc.utxoSet) {
        if (utxo.address == miner.address) {
            minerUtxos.push_back({utxo.amount, utxo.address, utxo.txHash, utxo.outputIndex});
        }
    }
    Transaction tx1 = miner.createTransaction(alice.address, 10.0, minerUtxos);
    bc.addTransaction(tx1);

    // 矿工转 5 BTC 给 Bob
    cout << "  [Step 4] 矿工转 5 BTC 给 Bob\n";
    Transaction tx2 = miner.createTransaction(bob.address, 5.0, minerUtxos);
    bc.addTransaction(tx2);

    // 挖矿 Block #2（确认以上交易）
    cout << "\n  [Step 5] 挖矿 Block #2（确认交易）\n";
    Block* block2 = bc.minePendingTransactions(miner.address);
    if (block2) block2->print();

    // 挖矿 Block #3
    cout << "\n  [Step 6] 再挖一个 Block #3\n";
    Block* block3 = bc.minePendingTransactions(miner.address);
    if (block3) block3->print();

    // 查看区块链状态
    bc.printChain();

    // 查看余额
    cout << "\n=== 余额查询 ===\n";
    cout << "  矿工余额: " << bc.getBalance(miner.address) << " BTC\n";
    cout << "  Alice 余额: " << bc.getBalance(alice.address) << " BTC\n";
    cout << "  Bob 余额:   " << bc.getBalance(bob.address) << " BTC\n";

    // 验证区块链
    cout << "\n=== 区块链验证 ===\n";
    cout << "  链是否有效: " << (bc.isChainValid() ? "✓ YES" : "✗ NO") << "\n";

    // 展示 UTXO 集合
    bc.printUTXOSet();
}

// ============================================================================
//  演示 6：篡改检测
// ============================================================================
void demo_tamper_detection() {
    separator("演示 6：篡改检测 — 为什么区块链不可篡改");

    cout << R"(
  区块链的不可篡改性来源于：

  1. 每个区块包含前一区块的哈希（链式结构）
  2. 改变任何数据 → 哈希变化 → 后续链断裂
  3. 要篡改历史，必须重算所有后续区块的 PoW
  4. 诚实网络持续增长 → 攻击者永远追不上

  演示：尝试篡改 Block #1 的交易
)";

    // 创建区块链
    Blockchain bc(3, 50.0);  // 低难度以便快速演示
    Wallet miner("tamper_test_miner");

    // 挖两个区块
    bc.minePendingTransactions(miner.address);
    bc.minePendingTransactions(miner.address);

    cout << "\n  原始区块链状态：\n";
    cout << "  链长度: " << bc.chain.size() << "\n";
    cout << "  链有效: " << (bc.isChainValid() ? "✓ YES" : "✗ NO") << "\n";

    // 尝试篡改
    cout << "\n  ⚠️  尝试篡改 Block #1 的 Merkle Root...\n";
    string originalMerkle = bc.chain[1].header.merkleRoot;
    bc.chain[1].header.merkleRoot = SHA256::hash("tampered_data");

    cout << "  篡改后链有效: " << (bc.isChainValid() ? "✓ YES" : "✗ NO") << "\n";
    if (!bc.isChainValid()) {
        cout << "  ✓ 检测到篡改！区块链的完整性保护生效！\n";
    }

    // 恢复
    bc.chain[1].header.merkleRoot = originalMerkle;
    cout << "\n  恢复后链有效: " << (bc.isChainValid() ? "✓ YES" : "✗ NO") << "\n";
}

// ============================================================================
//  演示 7：数字签名
// ============================================================================
void demo_digital_signature() {
    separator("演示 7：数字签名 — 身份验证与不可否认");

    cout << R"(
  数字签名解决两个问题：

  1. 身份验证：证明交易确实由私钥持有者发起
  2. 不可否认：签名者无法否认已签名的交易
  3. 完整性：交易内容在签名后不能被修改

  签名过程（简化版 ECDSA）：
    私钥 + 交易哈希 → 签名算法 → 数字签名

  验证过程：
    公钥 + 交易哈希 + 签名 → 验证算法 → 有效/无效

  关键点：
    - 只有私钥持有者能生成有效签名
    - 任何人都可以用公钥验证签名
    - 私钥永远不需要暴露
)";

    // 创建钱包
    Wallet alice("alice_secret_for_demo");
    Wallet bob("bob_secret_for_demo_2");

    // Alice 签名一条消息
    string message = "Alice sends 5 BTC to Bob";
    cout << "\n  消息: \"" << message << "\"\n";

    string signature = alice.sign(message);
    cout << "  Alice 的签名: " << signature.substr(0, 32) << "...\n";

    // 用 Alice 的公钥验证
    bool valid = Wallet::verifySignature(message, signature, alice.publicKey);
    cout << "  用 Alice 公钥验证: " << (valid ? "✓ 有效" : "✗ 无效") << "\n";

    // 用 Bob 的公钥验证（应该失败）
    bool invalid = Wallet::verifySignature(message, signature, bob.publicKey);
    cout << "  用 Bob 公钥验证:   " << (invalid ? "✓ 有效" : "✗ 无效（预期结果）") << "\n";

    // 篡改消息
    string tampered = "Alice sends 50 BTC to Bob";
    bool tamperedValid = Wallet::verifySignature(tampered, signature, alice.publicKey);
    cout << "\n  篡改消息验证: " << (tamperedValid ? "✓ 有效" : "✗ 无效（签名与消息绑定）") << "\n";
}

// ============================================================================
//  演示 8：Bitcoin 核心概念总结
// ============================================================================
void demo_summary() {
    separator("演示 8：Bitcoin 核心概念总结");

    cout << R"(
  ╔══════════════════════════════════════════════════════════════════╗
  ║                    Bitcoin 核心概念总结                          ║
  ╠══════════════════════════════════════════════════════════════════╣
  ║                                                                  ║
  ║  1. SHA-256 哈希函数                                            ║
  ║     - 区块哈希、交易ID、地址生成的基础                           ║
  ║     - 单向性 + 抗碰撞 = 安全性保证                               ║
  ║                                                                  ║
  ║  2. 区块链结构                                                  ║
  ║     - 区块通过哈希链接 → 不可篡改                                ║
  ║     - 改变历史 → 需要重算所有后续 PoW                            ║
  ║                                                                  ║
  ║  3. 工作量证明（PoW）                                           ║
  ║     - 矿工竞争寻找满足难度的哈希                                 ║
  ║     - 消耗真实算力 → 使作恶成本极高                               ║
  ║     - 难度动态调整 → 保持 10 分钟出块                            ║
  ║                                                                  ║
  ║  4. UTXO 模型                                                  ║
  ║     - 没有"账户"，只有"未花费输出"                               ║
  ║     - 像现金一样：花一张大钞，找回零钱                           ║
  ║     - 每笔交易消耗 UTXO，产生新 UTXO                             ║
  ║                                                                  ║
  ║  5. Merkle Tree                                                ║
  ║     - 交易的树状哈希结构                                         ║
  ║     - O(log n) 高效验证                                          ║
  ║     - SPV 轻节点的基础                                           ║
  ║                                                                  ║
  ║  6. 数字签名（ECDSA）                                           ║
  ║     - 私钥签名，公钥验证                                         ║
  ║     - 身份验证 + 不可否认 + 完整性                               ║
  ║     - "Not your keys, not your coins"                           ║
  ║                                                                  ║
  ║  7. 共识机制                                                    ║
  ║     - 最长链规则                                                 ║
  ║     - 51% 攻击的经济威慑                                         ║
  ║     - 去中心化网络的协调方式                                     ║
  ║                                                                  ║
  ╚══════════════════════════════════════════════════════════════════╝

  进一步学习建议：
    1. 阅读 Bitcoin 白皮书：https://bitcoin.org/bitcoin.pdf
    2. 运行 Bitcoin Core 全节点
    3. 学习 secp256k1 椭圆曲线数学
    4. 研究 SegWit、Lightning Network 等扩展方案
    5. 了解 Bitcoin Script 脚本语言
)" << endl;
}

// ============================================================================
//  主函数
// ============================================================================
int main() {
    cout << R"(
  ╔══════════════════════════════════════════════════════════════════╗
  ║           Bitcoin 原理教学演示 — C++ 从零实现                    ║
  ║                                                                  ║
  ║   本程序用 C++ 实现 Bitcoin 的核心概念，帮助你深入理解：         ║
  ║   SHA-256 · 区块链 · 工作量证明 · UTXO · Merkle Tree · 签名     ║
  ╚══════════════════════════════════════════════════════════════════╝
)";

    // 运行所有演示
    demo_sha256();
    pause_demo();

    demo_transaction();
    pause_demo();

    demo_merkle_tree();
    pause_demo();

    demo_proof_of_work();
    pause_demo();

    demo_blockchain();
    pause_demo();

    demo_tamper_detection();
    pause_demo();

    demo_digital_signature();
    pause_demo();

    demo_summary();

    return 0;
}
