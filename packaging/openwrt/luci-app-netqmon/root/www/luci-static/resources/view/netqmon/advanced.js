"use strict";
"require view";
"require form";

var zh = {
  "Network quality": "网络质量",
  "Accept Controller quality settings": "接受控制器下发的质量设置",
  "Passive observation": "被动观测",
  "Active probes": "主动探测",
  "Deep observation": "深度观测",
  "Retransmission estimates": "重传估算",
  "Congestion analysis": "拥塞分析",
  "Allow public probe targets": "允许公网探测目标",
  "Retry truncated DNS responses over TCP": "DNS 响应截断时通过 TCP 重试",
  "Upload capacity (bit/s)": "上行容量（比特/秒）",
  "Download capacity (bit/s)": "下行容量（比特/秒）",
  "Concurrent probes (1–4)": "并发探测数（1–4）",
  "Maximum targets (1–8)": "目标上限（1–8）",
  "Maximum probe streams (1–32)": "探测流上限（1–32）",
  "Quality queue limit (bytes)": "质量队列上限（字节）",
  "Probe timeout (ms)": "探测超时（毫秒）",
  "TCP handshake timeout (3–30 seconds)": "TCP 握手超时（3–30 秒）",
  "Interface sampling interval (seconds)": "接口采样间隔（秒）",
  "Probe source IP": "探测源 IP",
  "Local targets (JSON array)": "本地目标（JSON 数组）",
  "Allowed WAN interfaces (JSON array)": "允许的出口接口（JSON 数组）",
  "Allowed methods (JSON array)": "允许的探测方法（JSON 数组）",
  "Allowed IP addresses (JSON array)": "允许的 IP 地址（JSON 数组）",
  "Denied IP addresses (JSON array)": "禁止的 IP 地址（JSON 数组）",
  "Locked fields (JSON array)": "锁定字段（JSON 数组）",
  Inherit: "继承设置",
  Enabled: "启用",
  Disabled: "禁用",
  "Enabling a local target authorizes network requests to it.":
    "启用本地目标即授权向该目标发送网络请求。",

  "NetQMon Agent": "NetQMon 代理",
  "Tune capture, batching, flow lifecycle, protocol probing, and counter sanity settings.":
    "调整采集、批处理、连接流生命周期、数据包采样和接口计数器校验设置。",
  Advanced: "高级",
  "Poll interval (ms)": "轮询间隔（毫秒）",
  "BPF flow map polling interval.": "BPF 连接流表轮询间隔。",
  "Batch interval (ms)": "批量发送间隔（毫秒）",
  "Telemetry batch submission interval.": "遥测数据批量提交间隔。",
  "Maximum flows": "最大连接流数",
  "Maximum concurrent tracked network flows.":
    "可同时跟踪的最大网络连接流数量。",
  "Retry buffer (bytes)": "重试缓冲（字节）",
  "Maximum encoded telemetry bytes retained while the Controller is unavailable; oldest batches are dropped first.":
    "Controller 不可用时保留的已编码遥测最大字节数；超出时优先丢弃最早批次。",
  "TCP idle timeout (seconds)": "TCP 空闲超时（秒）",
  "Idle timeout before completing TCP flows.":
    "TCP 连接流完成前的空闲超时时间。",
  "UDP idle timeout (seconds)": "UDP 空闲超时（秒）",
  "Idle timeout before completing UDP flows.":
    "UDP 连接流完成前的空闲超时时间。",
  "Packet sampling": "数据包采样",
  "Capture bounded raw network payload for memory-only Collector DPI. Payload is never persisted.":
    "捕获有限原始网络载荷，仅用于 Collector 内存中的 DPI，不持久化。",
  "Packets per direction": "数据包采样包数",
  "Maximum sampled packets in each direction.":
    "每个方向最多采样的数据包数量。",
  "Sample bytes per packet": "每包数据包采样字节数",
  "Maximum bytes copied from one IP packet.": "从单个探测包复制的最大字节数。",
  "Sample bytes per flow": "每连接流数据包采样字节数",
  "Total sample byte budget shared by both directions.":
    "探测关联器为每条连接流保留的最大字节数。",
  "Interface counter sanity": "接口计数器校验",
  "Compare interface counters with captured flow bytes to detect degraded coverage.":
    "比较接口计数器和已采集连接流字节数，用于发现采集覆盖下降。",
  "Counter sanity minimum bytes": "计数器校验最小字节数",
  "Minimum interface byte delta before counter-gap warnings are considered.":
    "触发计数器差距告警前要求的最小接口字节变化量。",
  "Counter sanity max ratio": "计数器校验最大比例",
  "Warn when interface bytes exceed captured flow bytes by more than this ratio.":
    "当接口字节数超过已采集连接流字节数且比例高于此值时告警。",
  "Agent diagnostics": "代理诊断",
  "Policy WebSocket URL": "策略 WebSocket 地址",
  "Optional override for the policy connection; leave empty to derive it from the Controller address.":
    "可选的策略连接地址；留空时根据 Controller 地址自动生成。",
  "Allow unencrypted policy WebSocket": "允许未加密的策略 WebSocket",
  "Allow ws:// only for loopback or private IP addresses. Disable this when the Controller provides wss://.":
    "仅允许回环或私有 IP 地址使用 ws://。Controller 提供 wss:// 时可关闭。",
  "Client total limit backend": "客户端总限速后端",
  "Cache blocked application endpoints": "缓存被阻止的应用端点",
  "Blocks reconnects before identification, but may also block other applications using the same destination IP and port.":
    "可在识别前阻止重连，但也可能误阻止使用相同目标 IP 和端口的其他应用。",
  "Requires the matching netqmon-agent-priority package. The Agent checks topology and existing rules before enabling this backend.":
    "需要安装与代理版本匹配的 netqmon-agent-priority 软件包。启用前代理会检查拓扑和现有规则。",
  "Expose internal agent diagnostics for troubleshooting.":
    "暴露代理内部诊断信息以便排障。",
  "Log level": "日志级别",
  "Controls agent stdout/stderr verbosity. Use Debug only during short troubleshooting sessions.":
    "控制代理 stdout/stderr 详细程度。Debug 仅建议在短时间排障时使用。",
  Error: "错误",
  Warning: "警告",
  Info: "信息",
  Debug: "调试",
  Trace: "跟踪",
  "Update channel": "更新渠道",
  Stable: "稳定版",
  Beta: "测试版",
  "Select the release channel used when checking for Agent updates.":
    "选择检查代理更新时使用的发布渠道。",
};

function isZh() {
  var lang = (
    (L.env && L.env.lang) ||
    document.documentElement.lang ||
    ""
  ).toLowerCase();
  return lang.indexOf("zh") === 0;
}

function t(key) {
  return isZh() && zh[key] ? zh[key] : _(key);
}

function numberOption(section, name, title, description, def, min, max) {
  var o = section.option(form.Value, name, title);
  o.default = String(def);
  o.datatype = max ? "range(%d,%d)".format(min, max) : "min(%d)".format(min);
  o.rmempty = false;
  o.description = description;
  return o;
}

return view.extend({
  render: function () {
    var m, s, o;

    m = new form.Map("netqmon", t("NetQMon Agent"));
    m.description = t(
      "Tune capture, batching, flow lifecycle, protocol probing, and counter sanity settings.",
    );

    s = m.section(form.NamedSection, "main", "agent", t("Advanced"));
    s.addremove = false;

    numberOption(
      s,
      "poll_interval_ms",
      t("Poll interval (ms)"),
      t("BPF flow map polling interval."),
      1000,
      1,
    );
    numberOption(
      s,
      "batch_interval_ms",
      t("Batch interval (ms)"),
      t("Telemetry batch submission interval."),
      1000,
      1,
    );
    numberOption(
      s,
      "max_flows",
      t("Maximum flows"),
      t("Maximum concurrent tracked network flows."),
      65536,
      1,
    );
    numberOption(
      s,
      "telemetry_retry_buffer_bytes",
      t("Retry buffer (bytes)"),
      t(
        "Maximum encoded telemetry bytes retained while the Controller is unavailable; oldest batches are dropped first.",
      ),
      8388608,
      1,
    );

    numberOption(
      s,
      "tcp_idle_timeout_seconds",
      t("TCP idle timeout (seconds)"),
      t("Idle timeout before completing TCP flows."),
      120,
      1,
    );
    numberOption(
      s,
      "udp_idle_timeout_seconds",
      t("UDP idle timeout (seconds)"),
      t("Idle timeout before completing UDP flows."),
      30,
      1,
    );

    o = s.option(form.Flag, "sample_enabled", t("Packet sampling"));
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Capture bounded raw network payload for memory-only Collector DPI. Payload is never persisted.",
    );

    numberOption(
      s,
      "sample_max_packets_per_direction",
      t("Packets per direction"),
      t("Maximum sampled packets in each direction."),
      4,
      1,
      32,
    );
    numberOption(
      s,
      "sample_max_bytes_per_packet",
      t("Sample bytes per packet"),
      t("Maximum bytes copied from one IP packet."),
      1024,
      1,
      4096,
    );
    numberOption(
      s,
      "sample_max_bytes_per_flow",
      t("Sample bytes per flow"),
      t("Total sample byte budget shared by both directions."),
      4096,
      1,
      65536,
    );

    o = s.option(
      form.Flag,
      "interface_counter_sanity_enabled",
      t("Interface counter sanity"),
    );
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Compare interface counters with captured flow bytes to detect degraded coverage.",
    );

    numberOption(
      s,
      "interface_counter_min_bytes",
      t("Counter sanity minimum bytes"),
      t(
        "Minimum interface byte delta before counter-gap warnings are considered.",
      ),
      65536,
      1,
    );
    numberOption(
      s,
      "interface_counter_max_unaccounted_ratio",
      t("Counter sanity max ratio"),
      t(
        "Warn when interface bytes exceed captured flow bytes by more than this ratio.",
      ),
      4,
      1,
    );

    o = s.option(form.Value, "policy_ws_url", t("Policy WebSocket URL"));
    o.rmempty = true;
    o.placeholder = "wss://controller.example/v1/agent/policies/stream";
    o.description = t(
      "Optional override for the policy connection; leave empty to derive it from the Controller address.",
    );

    o = s.option(
      form.Flag,
      "allow_insecure_policy_ws",
      t("Allow unencrypted policy WebSocket"),
    );
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Allow ws:// only for loopback or private IP addresses. Disable this when the Controller provides wss://.",
    );

    o = s.option(
      form.Flag,
      "policy_client_total_enabled",
      t("Client total limit backend"),
    );
    o.default = "0";
    o.rmempty = false;
    o.description = t(
      "Requires the matching netqmon-agent-priority package. The Agent checks topology and existing rules before enabling this backend.",
    );

    o = s.option(
      form.Flag,
      "policy_application_endpoint_cache_enabled",
      t("Cache blocked application endpoints"),
    );
    o.default = "0";
    o.rmempty = false;
    o.description = t(
      "Blocks reconnects before identification, but may also block other applications using the same destination IP and port.",
    );

    o = s.option(form.Flag, "diagnostics_enabled", t("Agent diagnostics"));
    o.default = "0";
    o.rmempty = false;
    o.description = t("Expose internal agent diagnostics for troubleshooting.");

    o = s.option(form.ListValue, "log_level", t("Log level"));
    o.value("error", t("Error"));
    o.value("warn", t("Warning"));
    o.value("info", t("Info"));
    o.value("debug", t("Debug"));
    o.value("trace", t("Trace"));
    o.default = "info";
    o.rmempty = false;
    o.description = t(
      "Controls agent stdout/stderr verbosity. Use Debug only during short troubleshooting sessions.",
    );

    o = s.option(form.ListValue, "update_channel", t("Update channel"));
    o.value("stable", t("Stable"));
    o.value("beta", t("Beta"));
    o.default = "stable";
    o.rmempty = false;
    o.description = t(
      "Select the release channel used when checking for Agent updates.",
    );

    [
      ["quality_enabled", t("Network quality")],
      [
        "quality_remote_config_enabled",
        t("Accept Controller quality settings"),
      ],
      ["quality_passive_enabled", t("Passive observation")],
      ["quality_active_enabled", t("Active probes")],
      ["quality_deep_enabled", t("Deep observation")],
      ["quality_retransmission_enabled", t("Retransmission estimates")],
      ["quality_congestion_enabled", t("Congestion analysis")],
      ["quality_allow_external_targets", t("Allow public probe targets")],
      ["quality_dns_tcp_fallback", t("Retry truncated DNS responses over TCP")],
    ].forEach(function (field) {
      var option = s.option(form.ListValue, field[0], field[1]);
      option.value("", t("Inherit"));
      option.value("1", t("Enabled"));
      option.value("0", t("Disabled"));
      option.rmempty = true;
    });

    [
      ["quality_upload_bps", t("Upload capacity (bit/s)")],
      ["quality_download_bps", t("Download capacity (bit/s)")],
      ["quality_max_concurrent_probes", t("Concurrent probes (1–4)")],
      ["quality_max_targets", t("Maximum targets (1–8)")],
      ["quality_max_probe_streams", t("Maximum probe streams (1–32)")],
      ["quality_queue_max_bytes", t("Quality queue limit (bytes)")],
      ["quality_timeout_ms", t("Probe timeout (ms)")],
      [
        "quality_handshake_timeout_seconds",
        t("TCP handshake timeout (3–30 seconds)"),
      ],
      [
        "quality_interface_interval_seconds",
        t("Interface sampling interval (seconds)"),
      ],
      ["quality_source_address", t("Probe source IP")],
      ["quality_targets", t("Local targets (JSON array)")],
      ["quality_allowed_wans", t("Allowed WAN interfaces (JSON array)")],
      ["quality_allowed_methods", t("Allowed methods (JSON array)")],
      ["quality_allowlist", t("Allowed IP addresses (JSON array)")],
      ["quality_denylist", t("Denied IP addresses (JSON array)")],
      ["quality_locked_fields", t("Locked fields (JSON array)")],
    ].forEach(function (field) {
      var option = s.option(form.Value, field[0], field[1]);
      option.rmempty = true;
      if (field[0] === "quality_handshake_timeout_seconds")
        option.datatype = "range(3,30)";
      if (field[0] === "quality_targets")
        option.description = t(
          "Enabling a local target authorizes network requests to it.",
        );
    });

    return m.render();
  },
});
