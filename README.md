# 畸形字节流对抗编解码台（bytefence）

## 所属领域与场景

- **所属领域：系统与存储**
- **子方向：畸形字节流对抗编解码**
- **产品：嵌套 TLV 容器 BF02 的投喂/解码/正式册/隔离草稿/内存稳定看板**
- **正交说明：与 `projects/42-siloflux`（筒仓探头分片）不同机理，不考仓温/切流**

## 一键起环境

```bash
cd projects/43-bytefence
docker compose up -d --build
```

浏览器访问 `http://127.0.0.1:14721` ，工号 **fence01** / 口令 **fence01**。

本地开发（推荐跑题反馈）：

```bash
cd projects/43-bytefence
pip install -r requirements.txt
set BYTEFENCE_DB=data/bytefence.sqlite
uvicorn backend.bytefence.app:app --reload --port 14711
python -m pytest
```

环境变量 `BYTEFENCE_DB` 默认本地 `data/bytefence.sqlite`；Compose 内为 `/data/bytefence.sqlite`。

## 页面

| 页面 | 说明 |
| --- | --- |
| 登录 | 编解码值班登录 |
| 样本投喂台 | 十六进制/Base64 样本追加投喂与目录夹具 |
| 解码预览 | TLV 树预览与整包一次写入 |
| 正式记录册 | 解码成功的正式业务记录 |
| 隔离草稿台 | 畸形样本拒写后的隔离痕迹 |
| 内存与稳定看板 | 解码堆、尖峰、首包与齐套绿 |

## 容器格式（BF02）

字节序均为大端（BE）：

| 偏移 | 长度 | 含义 |
| --- | ---: | --- |
| 0 | 4 | 魔数 ASCII `BF02` |
| 4 | 1 | `version` 版本号 |
| 5 | … | TLV 序列：`tag` u16、`len` u32、value 字节 |

可选标签：`0x0001` 载荷 JSON、`0x0002` 嵌套容器、`0x0003` deflate 包裹、`0x0004` 字典项、`0x0005` 字典引用（u16 id）、`0x0006` 前一值 CRC32、`0x0007` 对齐填充。

投喂：`POST /api/fence/ingest/chunk`，字段 `session_code`、`stream_id`、`body`（hex/base64）、`encoding`。合法帧写入 `official_records`；基础畸形拒收并记隔离/拒收，**进程不崩**（主链路已实现浅树解析与结构化拒写）。

## 主接口

- `GET /api/fence/health`
- `POST /api/fence/session/enter` / `leave`
- `GET /api/fence/samples`、`/sessions`、`/records`、`/isolated`、`/buffers`
- `POST /api/fence/ingest/chunk`、`/ingest/oneshot`、`/decode/preview`
- `GET /api/fence/perf/snapshot`

十五个切口见 [CUTS.md](./CUTS.md)。

## 切口 11 已落地：对齐填充谎称禁跳游标（bytefence-11 / SMP-PAD-LIE-11）

当班口径固定为**甲路径 · 就地拒跳（`lane="A"`）**：`0x0007` 填充声明长度把游标
带出帧尾时，守卫在推进前判定，谎称落点只观测不推进（`cursor_after <= 帧长`
为硬不变量），该帧拒解、后继标签不解析、正式记录零增；拦截几何落
`pad_lie_events` 游标台账，并记拒收/隔离留痕。完整口径与验收证据见
[PAD-LIE-11.md](./PAD-LIE-11.md)。

- 标准样本：目录夹具 `SMP-PAD-LIE-11`（谎称 512 / 实给 8，落点越界 390B）
  与纠正版 `SMP-PAD-FIX-11`（填充长度如实 8，整包写入 `REC-PADLIE11-FIXED`）。
- 接口：`POST /api/fence/codec/pad-lie/block`（兼容 `hex_body` 或
  `body+encoding` 或 `sample_code`）、`POST /api/fence/pad-lie/storm`
  （并发风暴聚合）、`GET /api/fence/pad-lie/events`、`GET /api/fence/pad-lie/stats`。
- 投喂链对 pad 越界改为专属硬拒原因 `对齐填充长度谎称越界` 并清空毒缓冲；
  单流缓冲另有 `BYTEFENCE_MAX_STREAM_BUFFER_KB` 内存预算；看板新增进程实测
  RSS 水位与守卫计数（`BYTEFENCE_RSS_LIMIT_KB` 默认 512MB）。
- 验证：`python -m pytest`（76 passed，含 `tests/test_pad_lie_11.py` 的 62 个收集项）；
  真实 uvicorn 下 33 项 HTTP 断言、1024 路 512/64 极限风暴零异常零越界、
  jsdom 挂载完整页面 25 项交互断言全过。

## 种子

`fixtures/`：≥5 样本夹具（合法 + 多种畸形）、≥2 路解码会话、正式记录、隔离草稿、半包缓冲与内存快照种子行。