# 验收证据 — 20006
- 实跑环境：go1.22.12 linux/amd64，Python 3.12.3（2026-12-29 复核）。
- `./verify.sh solution` → RESULT PASS 113/113，exit 0（HTTP 全方法鉴权+签名游标、gRPC 18 项、持久化/原子性 7 项）。
- `./verify.sh workspace` → RESULT FAIL 20/113，exit 1（初始缺陷版）；空目录 → FAIL 1/113（分母固定，不崩溃）。
- 变异（solution 副本破坏，均 FAIL）：禁用 startGRPC 95/113（18 项 grpc_* 全 FAIL）、PG 非原子两步写 111/113、405 先于鉴权 108/113、游标不验签 111/113；此前轮次去租户隔离/去幂等/去鉴权亦均 FAIL（见 evidence.log）。
- `./coldstart.sh` → 真 gRPC 18/18 PASS + COLDSTART PASS。
- `python3 tests/blackbox_proof.py` → BLACKBOX PROOF PASS：硬编码规避 15/113 FAIL、跳过持久化探针 FAIL、参考持久化探针 PASS、alt 实现（内部改名+游标前缀不同）PASS 113/113。
- 真 PostgreSQL 16.2（pgserver 二进制，TCP+SCRAM，新库，v1.1 代码基）：PG-backed verifier 74/74、gRPC 6/6、create→重启→get/replay 全 PASS；该轮发现并修复幂等键 NUL 字节 bug。
- 原始输出见 evidence.log（含 35/35 → 74/74 → 113/113 各轮记录）。
- 未验证：Docker/compose 未在本机实跑（无 Docker），仅文件提供；113 硬化版的原子多语句 PG 写经 wire-protocol fake（SCRAM+事务语义+故障注入）验证，未在真 PostgreSQL 上复跑，已明示。
