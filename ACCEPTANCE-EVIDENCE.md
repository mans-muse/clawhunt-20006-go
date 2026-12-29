# 验收证据 — 20006
- 实跑环境：go1.22.12 linux/amd64，Python 3.12.3（2026-12-29 复核）。
- `./verify.sh solution` → RESULT PASS 74/74，exit 0。
- `./verify.sh workspace` → RESULT FAIL 17/74，exit 1（初始缺陷版）。
- 空目录 → RESULT FAIL 1/74；无 Go 工具链 → RESULT FAIL 1/74（分母固定，不崩溃）。
- 变异（solution 副本 sed 破坏）：去租户隔离 60/74 FAIL、去幂等 69/74 FAIL、去鉴权 56/74 FAIL。
- 原始输出见 evidence.log（含硬化前 35/35 记录与硬化后 74/74 记录）。
- 未验证：Docker/compose 未在本机实跑（无 Docker），仅文件提供；Go 工具链为临时下载的官方 1.22.12。
- 合并复核（补齐版 gRPC/PG/coldstart + 74 硬化）：solution 74/74、workspace 17/74、空目录 1/74；coldstart.sh 真 gRPC 6/6 PASS；fakepg 持久化：创建 201、重启后 GET 200、幂等重放 200 同 id、异租户同 key 201 新 id。Docker/compose 仍未实跑（无 Docker），PG 为 wire fake 非真 Postgres 16。
