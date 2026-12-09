import { request } from "./api.js";
import { shortTime } from "./format.js";

// 必须与 fixtures/samples.json 的 SMP-PAD-LIE-11 / SMP-PAD-FIX-11 以及
// backend.bytefence.codec.pad_lie 的 canonical_* 十六进制保持一致
// （tests/test_pad_lie_11.py 有漂移断言）。
export const CANONICAL_PAD_LIE_HEX =
  "4246303201000700000200000000000000000000010000006c7b227265636f72645f6964223a225245432d5041444c494531312d4e455854222c227469746c65223a22e5908ee7bba7e4b9b1e5ba8fe6a087e7adbe222c22626f6479223a22e5a1abe58585e8b68ae7958ce5908ee4b88de5be97e8a2abe8a7a3e69e90e585a5e5868c227d";

export const CANONICAL_PAD_FIXED_HEX =
  "424630320100070000000800000000000000000001000000677b227265636f72645f6964223a225245432d5041444c494531312d4649584544222c227469746c65223a22e7baa0e6ada3e5908ee5afb9e9bd90e5a1abe58585222c22626f6479223a22e5a1abe58585e995bfe5baa6e5b7b2e5a682e5ae9ee7baa0e6ada3227d";

const BLOCK_PATH = "/api/fence/codec/pad-lie/block";
const STORM_PATH = "/api/fence/pad-lie/storm";

function outcomeText(outcome) {
  return (
    {
      REFUSED_IN_PLACE: "就地拒跳",
      SAFE_NO_LIE: "填充诚实",
      REJECTED_FRAME: "结构拒绝",
      TRUNCATED_HEADER: "头截断",
      WORKER_ERROR: " Worker 异常",
      UNKNOWN: "未知结局",
    }[outcome] || outcome || "—"
  );
}

function mb(kb) {
  const v = Number(kb) || 0;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} MB`;
  return `${v.toFixed(0)} KB`;
}

export const PadLieGuard = {
  props: {
    sessionCode: { type: String, default: "" },
    token: { type: String, default: "" },
  },
  emits: ["load-hex", "after-guard"],
  data() {
    return {
      preset: "lie",
      hex: CANONICAL_PAD_LIE_HEX,
      busy: false,
      stormBusy: false,
      verdict: null,
      storm: null,
      events: [],
      stats: null,
      error: "",
      total: 64,
      concurrency: 16,
    };
  },
  computed: {
    ruler() {
      const v = this.verdict;
      if (!v || !v.jump || v.outcome !== "REFUSED_IN_PLACE") return null;
      const frameLen = Number(v.frame_len) || 0;
      const target = Number(v.jump.target_offset) || 0;
      const maxCoord = Math.max(frameLen, target, 1);
      const valueStart = Number(v.cursor?.cursor_after_header ?? 11) || 11;
      const pct = (x) => `${((Number(x) / maxCoord) * 100).toFixed(2)}%`;
      return {
        maxCoord,
        pct,
        headerW: pct(5),
        padHdrW: pct(Math.max(0, valueStart - 5)),
        actualW: pct(Math.max(0, frameLen - valueStart)),
        cliffW: pct(Math.max(0, target - frameLen)),
        legalLeft: pct(frameLen),
        frozenLeft: pct(valueStart),
        targetLeft: pct(target),
      };
    },
  },
  watch: {
    sessionCode() {
      this.loadEvents();
    },
  },
  mounted() {
    this.loadEvents();
    this.loadStats();
  },
  methods: {
    shortTime,
    outcomeText,
    mb,
    applyPreset() {
      if (this.preset === "lie") this.hex = CANONICAL_PAD_LIE_HEX;
      else if (this.preset === "fixed") this.hex = CANONICAL_PAD_FIXED_HEX;
    },
    loadToDesk() {
      this.$emit("load-hex", this.hex);
    },
    async loadEvents() {
      if (!this.token) return;
      try {
        const q = this.sessionCode
          ? `?session_code=${encodeURIComponent(this.sessionCode)}&limit=12`
          : "?limit=12";
        this.events = await request(`/api/fence/pad-lie/events${q}`, { token: this.token });
      } catch (err) {
        this.events = [];
      }
    },
    async loadStats() {
      if (!this.token) return;
      try {
        this.stats = await request("/api/fence/pad-lie/stats", { token: this.token });
      } catch (_err) {
        this.stats = null;
      }
    },
    async probe() {
      if (!this.sessionCode || !this.hex.trim()) return;
      this.busy = true;
      this.error = "";
      try {
        this.verdict = await request(BLOCK_PATH, {
          method: "POST",
          token: this.token,
          body: { session_code: this.sessionCode, hex_body: this.hex.trim() },
        });
        this.$emit("after-guard");
        await this.loadEvents();
        await this.loadStats();
      } catch (err) {
        this.error = err.message || "探测失败";
      } finally {
        this.busy = false;
      }
    },
    async runStorm() {
      if (!this.sessionCode) return;
      this.stormBusy = true;
      this.error = "";
      try {
        this.storm = await request(STORM_PATH, {
          method: "POST",
          token: this.token,
          body: {
            session_code: this.sessionCode,
            total: Number(this.total) || 64,
            concurrency: Number(this.concurrency) || 16,
          },
        });
        this.$emit("after-guard");
        await this.loadEvents();
        await this.loadStats();
      } catch (err) {
        this.error = err.message || "风暴演练失败";
      } finally {
        this.stormBusy = false;
      }
    },
  },
  template: `
    <section class="desk-panel pad-guard">
      <header class="panel-head">
        <h2>
          填充游标守卫 · SMP-PAD-LIE-11
          <span class="lane-badge">当班口径 甲路径 · 就地拒跳</span>
        </h2>
        <p>0x0007 对齐填充的长度吹牛把游标带出帧尾时，守卫在推进前判定：谎称落点只观测、不推进；游标冻结在合法界内，后继标签不再解析，正式记录零增。</p>
      </header>

      <div class="pad-toolbar">
        <label class="pad-preset">
          <span>样本</span>
          <select v-model="preset" @change="applyPreset">
            <option value="lie">SMP-PAD-LIE-11 · 谎称 512 / 实给 8</option>
            <option value="fixed">SMP-PAD-FIX-11 · 纠正版（长度如实 8）</option>
            <option value="custom">自定义正文</option>
          </select>
        </label>
        <label class="wide-field pad-hex-field">
          <span>帧正文（hex，可编辑）</span>
          <textarea v-model="hex" rows="4" spellcheck="false" class="pad-hex"></textarea>
        </label>
        <div class="pad-actions">
          <button type="button" class="pad-primary" :disabled="busy" @click="probe">
            {{ busy ? "探测中…" : "单发拒跳探测" }}
          </button>
          <button type="button" class="ghost" @click="loadToDesk">载入到投喂台 / 解码预览</button>
        </div>
      </div>

      <div v-if="error" class="pad-error">{{ error }}</div>

      <div v-if="verdict" class="pad-verdict" :class="verdict.outcome === 'REFUSED_IN_PLACE' ? 'is-block' : 'is-pass'">
        <div class="pad-verdict-head">
          <span class="outcome-chip" :class="verdict.outcome === 'REFUSED_IN_PLACE' ? 'chip-block' : 'chip-ok'">
            结局单选：{{ outcomeText(verdict.outcome) }}（{{ verdict.lane }} 路径）
          </span>
          <span class="num pad-ids">事件 #{{ verdict.event_id || "—" }} · 拒收 #{{ verdict.reject_id || "—" }} · 隔离草稿 #{{ verdict.draft_id || "—" }}</span>
        </div>
        <p class="pad-detail">{{ verdict.detail }}</p>

        <div v-if="ruler" class="pad-ruler-wrap">
          <div class="pad-ruler">
            <div class="ruler-seg seg-head" :style="{ width: ruler.headerW }">帧头5</div>
            <div class="ruler-seg seg-padhdr" :style="{ width: ruler.padHdrW }">pad头6</div>
            <div class="ruler-seg seg-actual" :style="{ width: ruler.actualW }">实有字节</div>
            <div class="ruler-seg seg-cliff" :style="{ width: ruler.cliffW }">越界悬崖 {{ verdict.jump.overflow_by }}B</div>
            <div class="ruler-marker marker-frozen" :style="{ left: ruler.frozenLeft }" title="守卫后游标（冻结）"></div>
            <div class="ruler-marker marker-legal" :style="{ left: ruler.legalLeft }" title="合法边界=帧尾"></div>
            <div class="ruler-marker marker-lie" :style="{ left: ruler.targetLeft }" title="谎称落点（禁止推进）"></div>
          </div>
          <div class="ruler-legend">
            <span><i class="dot dot-frozen"></i>守卫后游标 {{ verdict.cursor.cursor_after_guard }}（不得越界）</span>
            <span><i class="dot dot-legal"></i>合法边界 {{ verdict.jump.legal_limit }}</span>
            <span><i class="dot dot-lie"></i>谎称落点 {{ verdict.jump.target_offset }}（{{ verdict.jump.overflow_by }}B 出界，已拒跳）</span>
          </div>
        </div>

        <table class="pad-geo-table num">
          <tbody>
            <tr><td>声明填充长度</td><td>{{ verdict.jump.requested_delta }} B</td>
                <td>守卫实际推进</td><td class="ok-text">{{ verdict.jump.applied_delta }} B（拒跳）</td></tr>
            <tr><td>合法边界（帧长）</td><td>{{ verdict.frame_len }} B</td>
                <td>游标守卫后位置</td><td :class="verdict.cursor.cursor_after_guard <= verdict.frame_len ? 'ok-text' : 'bad-text'">{{ verdict.cursor.cursor_after_guard }} B</td></tr>
            <tr><td>越界跳转是否允许</td><td :class="verdict.jump.allowed ? 'bad-text' : 'ok-text'">{{ verdict.jump.allowed ? "允许（故障）" : "不允许" }}</td>
                <td>本响应正式记录新增</td><td class="ok-text">{{ verdict.official_delta }} 条（{{ verdict.official_before }} → {{ verdict.official_after }}）</td></tr>
          </tbody>
        </table>
      </div>

      <div class="pad-storm">
        <h3>并发争用 / 填充谎称风暴</h3>
        <div class="storm-controls">
          <label>路数 <input type="number" min="1" max="512" v-model.number="total" /></label>
          <label>并发 <input type="number" min="1" max="64" v-model.number="concurrency" /></label>
          <button type="button" class="pad-primary" :disabled="stormBusy" @click="runStorm">
            {{ stormBusy ? "风暴演练中…" : "发起并发风暴（服务端扇出）" }}
          </button>
        </div>
        <div v-if="storm" class="storm-result" :class="storm.contention_safe ? 'is-pass' : 'is-bad'">
          <div class="storm-chips">
            <span class="storm-chip">发起 {{ storm.total }}</span>
            <span class="storm-chip chip-block">全员拒跳 {{ storm.refused }}</span>
            <span class="storm-chip" :class="storm.errors ? 'chip-bad' : 'chip-ok'">异常 {{ storm.errors }}</span>
            <span class="storm-chip" :class="storm.jumps_succeeded ? 'chip-bad' : 'chip-ok'">越界跳成功 {{ storm.jumps_succeeded }}</span>
            <span class="storm-chip" :class="storm.cursor_breaches ? 'chip-bad' : 'chip-ok'">游标出界 {{ storm.cursor_breaches }}</span>
            <span class="storm-chip" :class="storm.official_delta ? 'chip-bad' : 'chip-ok'">正式册增量 {{ storm.official_delta }}</span>
            <span class="storm-chip" :class="storm.rss_ok ? 'chip-ok' : 'chip-bad'">内存 {{ mb(storm.rss_after_kb) }} / 线 {{ mb(storm.rss_limit_kb) }}</span>
            <span class="storm-chip">耗时 {{ storm.elapsed_ms }} ms · {{ storm.throughput_rps }} rps</span>
          </div>
          <p class="pad-detail">{{ storm.detail }}</p>
        </div>
      </div>

      <div class="pad-ledger">
        <h3>填充游标台账 <span class="muted">（三面之一：游标面证据流）</span></h3>
        <div v-if="stats" class="pad-stats">
          <span>累计事件 <b>{{ stats.total_events }}</b></span>
          <span class="ok-text">拒跳 <b>{{ stats.refused }}</b></span>
          <span>诚实填充 <b>{{ stats.safe }}</b></span>
          <span>截断 <b>{{ stats.truncated }}</b></span>
          <span>进程 RSS <b>{{ mb(stats.rss.rss_kb) }}</b> / 水位线 {{ mb(stats.rss.rss_limit_kb) }}
            <b :class="stats.rss.rss_ok ? 'ok-text' : 'bad-text'">{{ stats.rss.rss_ok ? "在水位内" : "越线" }}</b>
          </span>
        </div>
        <table class="registry-table pad-events-table">
          <thead>
            <tr><th>#</th><th>结局</th><th>样本</th><th>声明 / 落点 / 边界</th><th>溢出</th><th>游标后</th><th>跳</th><th>时间</th></tr>
          </thead>
          <tbody>
            <tr v-for="e in events" :key="e.id">
              <td class="num">{{ e.id }}</td>
              <td><span class="mini-chip" :class="e.verdict === 'REFUSED_IN_PLACE' ? 'chip-block' : 'chip-ok'">{{ outcomeText(e.verdict) }}</span></td>
              <td class="num">{{ e.sample_code || "—" }}</td>
              <td class="num">{{ e.declared_len ?? "—" }} / {{ e.claimed_end ?? "—" }} / {{ e.legal_limit ?? "—" }}</td>
              <td class="num" :class="e.overflow_by ? 'bad-text' : ''">{{ e.overflow_by ?? 0 }}</td>
              <td class="num">{{ e.cursor_after ?? "—" }}</td>
              <td :class="e.jump_allowed ? 'bad-text' : 'ok-text'">{{ e.jump_allowed ? "允许" : "拒" }}</td>
              <td>{{ shortTime(e.created_at) }}</td>
            </tr>
          </tbody>
        </table>
        <p v-if="!events.length" class="muted">尚无填充游标事件，点“单发拒跳探测”生成第一条。</p>
      </div>
    </section>
  `,
};
