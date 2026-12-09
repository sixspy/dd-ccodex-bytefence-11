import { bytesText, flagChip, kbText, msText } from "./format.js";

export const StabilityBoard = {
  props: {
    snapshot: { type: Object, default: null },
  },
  computed: {
    flags() {
      return (this.snapshot && this.snapshot.budget) || {};
    },
    runtime() {
      return (this.snapshot && this.snapshot.runtime) || null;
    },
    padGuard() {
      return (this.snapshot && this.snapshot.pad_guard) || null;
    },
    rssPercent() {
      const r = this.runtime;
      if (!r || !r.rss_limit_kb) return 0;
      return Math.min(100, Math.round((Number(r.rss_kb) / Number(r.rss_limit_kb)) * 1000) / 10);
    },
  },
  methods: {
    bytesText,
    kbText,
    msText,
    flagChip,
    mb(kb) {
      const v = Number(kb) || 0;
      return v >= 1024 ? `${(v / 1024).toFixed(1)} MB` : `${v.toFixed(0)} KB`;
    },
  },
  template: `
    <section class="desk-panel">
      <header class="panel-head">
        <h2>内存与稳定看板</h2>
        <p>解码堆、尖峰与首包延迟；齐套绿须与实测进程水位、填充守卫拒跳台账同屏核对。</p>
      </header>
      <div v-if="snapshot" class="perf-grid">
        <div class="perf-card">
          <h3>解码堆（估算）</h3>
          <p class="big num">{{ kbText(snapshot.decode_heap_kb) }}</p>
          <p>{{ flagChip(flags.heap_ok, '在阈内', '越阈') }}</p>
        </div>
        <div class="perf-card">
          <h3>尖峰堆（估算）</h3>
          <p class="big num">{{ kbText(snapshot.peak_heap_kb) }}</p>
          <p>{{ flagChip(flags.peak_ok, '在阈内', '越阈') }}</p>
        </div>
        <div class="perf-card">
          <h3>首包</h3>
          <p class="big num">{{ msText(snapshot.ttfb_ms) }}</p>
          <p>{{ flagChip(flags.ttfb_ok, '达标', '偏慢') }}</p>
        </div>
        <div class="perf-card" :class="runtime && !runtime.rss_ok ? 'card-danger' : ''">
          <h3>进程实测 RSS</h3>
          <p class="big num">{{ runtime ? mb(runtime.rss_kb) : '—' }}</p>
          <p v-if="runtime">水位线 {{ mb(runtime.rss_limit_kb) }} · 峰值 {{ mb(runtime.peak_rss_kb) }}</p>
          <div v-if="runtime" class="rss-bar"><div class="rss-bar-fill" :class="runtime.rss_ok ? 'fill-ok' : 'fill-bad'" :style="{ width: rssPercent + '%' }"></div></div>
          <p>{{ runtime ? flagChip(runtime.rss_ok, '内存水位在限内', '内存越线') : '无实测' }}</p>
        </div>
        <div class="perf-card">
          <h3>齐套绿</h3>
          <p class="big">{{ snapshot.budget_green ? '已亮' : '未亮' }}</p>
          <p>稳定分 {{ snapshot.stability }}</p>
        </div>
        <div class="perf-card">
          <h3>填充守卫（切口11）</h3>
          <p class="big num">{{ padGuard ? padGuard.refused : '—' }} <span class="card-sub">次拒跳</span></p>
          <p v-if="padGuard">台账事件 {{ padGuard.total_events }} · 口径 {{ padGuard.lane }} 路径</p>
          <p v-if="padGuard && padGuard.gauge" class="muted">在途 {{ padGuard.gauge.in_flight }} · 累计调用 {{ padGuard.gauge.calls }} · 异常 {{ padGuard.gauge.errors }}</p>
        </div>
        <p class="wide-note">已解码样本 {{ snapshot.samples_decoded }} · 拒收 {{ snapshot.rejects_count }} · 载荷 {{ bytesText(snapshot.payload_bytes) }} · 正式册总量 {{ snapshot.official_total ?? '—' }}</p>
        <p class="wide-note muted">{{ snapshot.notes }}</p>
      </div>
      <p v-else class="muted">尚无快照</p>
    </section>
  `,
};
