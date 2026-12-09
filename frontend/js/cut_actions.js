export function buildCutBody(cut, sessionCode, streamId) {
  const base = { session_code: sessionCode, stream_id: streamId || "demo-stream" };
  if (cut === 10 || cut === 15) {
    if (cut === 15) {
      return {};
    }
    return { session_code: sessionCode };
  }
  if (cut === 12 || cut === 13) {
    return base;
  }
  if (cut === 14) {
    return { session_code: sessionCode, last_block: 3 };
  }
  if (cut === 2) {
    return { session_code: sessionCode, hex_body: "42414430" };
  }
  if (cut === 11) {
    // SMP-PAD-LIE-11 标准填充谎称样本（与 pad_lie_guard.js / fixtures 同源）。
    return {
      session_code: sessionCode,
      hex_body:
        "4246303201000700000200000000000000000000010000006c7b227265636f72645f6964223a225245432d5041444c494531312d4e455854222c227469746c65223a22e5908ee7bba7e4b9b1e5ba8fe6a087e7adbe222c22626f6479223a22e5a1abe58585e8b68ae7958ce5908ee4b88de5be97e8a2abe8a7a3e69e90e585a5e5868c227d",
    };
  }
  return { session_code: sessionCode, hex_body: "424630320100" };
}