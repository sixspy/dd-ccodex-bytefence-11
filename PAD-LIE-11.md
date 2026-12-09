# bytefence-11 · SMP-PAD-LIE-11 落地口径与验收记录

> 切口：**11 · 对齐填充谎称禁跳游标**（`backend/bytefence/codec/pad_lie.py`）
> 复现条件：**SMP-PAD-LIE-11**（填充长度把游标带出 BF02 帧合法边界）
> 当班选定路径：**甲路径（LANE = "A"）· 就地拒跳**，选定后未改口、未与乙口径混用。

## 1. 当班口径（单选结局）

每次对填充守卫的提交，可观测写入结局只有一个：

| 字段 | 取值 | 含义 |
| --- | --- | --- |
| `lane` | `"A"` | 甲路径·就地拒跳 |
| `outcome` | `REFUSED_IN_PLACE` | 填充谎称命中，守卫在推进前拒跳 |
| `jump.allowed` | `false` | 谎称落点**不允许**用于移动游标 |
| `jump.applied_delta` | `0` | 守卫对填充值区的实际推进步长为 0 |
| `cursor.cursor_after_guard` | 恒 `<= frame_len` | 游标物理上不出合法边界（硬不变量，有测试/fuzz 覆盖） |
| `wrote` / `official_added` | `false` / `0` | 切口端点永不写正式册；每次响应回带 `official_before→after` 对账 |

命中谎称的帧整体拒解，填充之后的后继 TLV 不再解析——标准样本里的后继伪记录
`REC-PADLIE11-NEXT` 在任何路径下都不会进入 `official_records`。

与乙路径的边界：本刀**不实现**“隔离草稿 + 纠正闸门状态机”。拦截产生的
`isolated_drafts` / `ingest_rejects` 只是与全站畸形样本一致的**拒收留痕**；
纠正后的样本（夹具 `SMP-PAD-FIX-11`，填充长度如实写 8）走既有
`/api/fence/decode/preview` + `/api/fence/ingest/oneshot` 标准链路完成
“纠正后继续解码”，已实测写入 `REC-PADLIE11-FIXED`。

## 2. 攻击样本几何（SMP-PAD-LIE-11）

```
42463032            BF02 魔数
01                  version = 1
0007                tag = 0x0007 对齐填充
00000200            声明填充长度 = 512（吹牛）
0000000000000000    实际只给 8 个零字节
0001 0000006c ...   后继 0x0001 载荷（REC-PADLIE11-NEXT，越界后不得入册）
```

- 帧长 `133`；pad 头后诚实游标 `value_start = 11`；
- 谎称落点 `claimed_end = 11 + 512 = 523`；
- 越界 `overflow_by = 523 - 133 = 390` 字节。

同一 hex 三处同源并带漂移断言：`fixtures/samples.json`（`SMP-PAD-LIE-11`）、
`pad_lie.canonical_pad_lie_hex()`、`frontend/js/pad_lie_guard.js` /
`cut_actions.js`；`tests/test_pad_lie_11.py::test_canonical_sample_matches_fixture_catalog`
保证不漂移。

## 3. 三面同时达标（假绿三角）

1. **填充游标面**：纯函数 `inspect_pad_cursor()` 有界扫描，完整几何落
   `pad_lie_events` 表（偏移/声明/落点/边界/溢出/守卫后游标/是否允许跳），
   `GET /api/fence/pad-lie/events` 可查；前端「填充游标守卫」卡片用标尺
   画出帧头/pad 头/实有字节/越界悬崖与三条游标标记。
2. **正式记录册**：拦截事务内前后计数对账；`GET /records` 基线
   `DEC-2508A = 1`（`REC-SEED-01`，种子基线已知），所有攻击后仍为 1，
   混合流量中仅 20 条合法帧与 1 条纠正帧落册。
3. **进度展示面**：主投喂链把 pad 越界从“半包等待”（旧口径会把毒缓冲
   留存并显示缓冲增长）改为**专属硬拒原因** `对齐填充长度谎称越界`，
   清空毒缓冲（`buffer_len=0`）；投喂台结果区与顶部进度条如实显示
   “填充谎称已就地拒跳：游标未越界……毒缓冲已清空”，解码预览回带
   `pad_cursor` 几何块。

另加单流缓冲内存预算 `BYTEFENCE_MAX_STREAM_BUFFER_KB`（默认 4096），
防止超大声明诱导无限累积。

## 4. 并发与内存多目标

- 每个请求独立 SQLite 连接；判定为无共享状态纯函数；进程内按库路径
  `RLock` 串行化事务 + `busy_timeout=30s`，消除高并发写锁互踩。
- 新增 `POST /api/fence/pad-lie/storm`（上限 512 路 / 64 并发）服务端扇出，
  回传 `refused/errors/jumps_succeeded/cursor_breaches/official_delta/RSS`。
- 实测（真实 uvicorn + HTTP，非 TestClient 单测）：
  - 外部 **128 路 / 32 线程**并发打 `/codec/pad-lie/block`：128/128 拒跳，
    0 非 200、0 跳转成功、0 游标出界、正式册增量 0；
  - 风暴端点 **128/32**：全员拒跳、0 异常；
  - 极限 **512/64 连打两轮（共 1024 路）**：1024/1024 拒跳、0 异常、
    0 越界、正式册零增；
  - 混合流量 **40 路谎言 chunk + 20 路合法帧并发**：40/40 硬拒，
    20/20 合法帧全部落册（无漏写），`REC-PADLIE11-NEXT` 不在册；
  - 进程实测 RSS 约 49.7 MB → 反复风暴后约 70 MB，水位线
    `BYTEFENCE_RSS_LIMIT_KB` 默认 524288 KB（512 MB），`rss_ok=true`；
    服务全程 `/api/fence/health = 200`，日志无 Traceback / 500。
  - 注：512/64 首轮曾出现 30/20 个 `database is locked`（功能判定仍全对），
    已通过写串行锁 + busy 超时根治，修复后两轮零异常（有复现脚本证据）。

## 5. 收工页面（均已真实挂载/请求验证）

五个页签保持齐备并增强：**样本投喂台**（内含「填充游标守卫」控制台：
单发探测、游标标尺、64 路风暴按钮、台账表、RSS 统计）、**解码预览**
（pad 游标体检块）、**内存与稳定看板**（新增“进程实测 RSS”水位条与
“填充守卫（切口11）”计数卡，数据来自 `/perf/snapshot` 实测字段）、
**正式记录册**、**隔离草稿台**（新增专属原因中文标签与成组计数）。

前端 Vue 3.5.47 已本地化到 `frontend/js/vendor/vue.global.prod.js`
（`index.html` 本地优先 + CDN 兜底），离线/无头环境也能渲染。

## 6. 验证方式与结果（禁止只靠读源码）

```bash
# 依赖（已在 /workspace/.venv 安装）
python -m pytest -q                      # 76 passed（基线 14 + 切口11 新增 62 个收集项）

# 起真实服务
BYTEFENCE_DB=/tmp/pad11/live/bytefence.sqlite \
  .venv/bin/uvicorn backend.bytefence.app:app --host 127.0.0.1 --port 14711
# 登录 fence01 / fence01；浏览器打开 http://127.0.0.1:14711
```

- 仓内测试：`76 passed`。新增 `tests/test_pad_lie_11.py` 共 15 个测试函数、
  其中 fuzz 用例参数化 12 声明长度 × 4 实际长度 = 48 组，合计 62 个收集项，
  覆盖几何不变量、fuzz 变体、嵌套容器内 pad 谎言、夹具漂移、HTTP 三面、
  鉴权/400/404、投喂硬拒与缓冲清空、纠正续解、风暴端点、24 线程服务级争用、
  前端资源接线。
- 真实 HTTP 验收脚本（33 项断言）：`/tmp/pad11/live_verify.py` →
  `checks=33 failures=0 ALL LIVE CHECKS PASSED`（静态资源、登录基线、单发、
  128 外部并发、128 风暴、40+20 混合、纠正、三账面、RSS、存活）。
- 真实浏览器内核级渲染验收：jsdom + 本地 Vue 挂载完整 `shell.js` 对接运行中
  后端，程序化点击五个页签与守卫按钮，**25 项 UI 断言全过**；该过程真实
  抓到并修复了 `pad_lie_guard.js` 事件表两个 `:class` 属性嵌套双引号
  导致的模板编译错误（该缺陷会使整页挂载失败）。

## 7. 变更文件（切口 11 相关）

- 核心：`backend/bytefence/codec/pad_lie.py`（守卫/服务/风暴/台账/RSS 仪表）
- 内核：`backend/bytefence/codec/frame.py`（pad 越界专属硬拒原因、预览游标几何）
- 入库：`backend/bytefence/db.py`（`pad_lie_events` 表、busy_timeout、进程写锁）
- 链路：`backend/bytefence/stream/decode_ingest.py`（pad 硬拒标记、单流内存预算）
- 路由：`backend/bytefence/routes_cuts.py`（富入参 + `/pad-lie/storm`）、
  `backend/bytefence/routes_read.py`（`/pad-lie/events`、`/pad-lie/stats`）
- 看板：`backend/bytefence/perf/snapshot.py`（实测 RSS + 守卫汇总）
- 词汇/种子/夹具：`vocab.py`、`seed.py`、`fixtures/samples.json`、
  `fixtures/isolated_drafts.json`
- 前端：`js/pad_lie_guard.js`（新）、`js/shell.js`、`js/cut_actions.js`、
  `js/ingest_desk.js`、`js/decode_preview.js`、`js/stability_board.js`、
  `css/fence.css`、`index.html`、`js/vendor/vue.global.prod.js`（新）
- 测试：`tests/test_pad_lie_11.py`（新）、`tests/test_cuts.py`（切口 11 由
  pending 空桩断言改为甲路径契约断言；其余 14 切口空桩断言保持不变）
