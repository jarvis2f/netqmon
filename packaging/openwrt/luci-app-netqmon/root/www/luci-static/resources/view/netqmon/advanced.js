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
  "Follow Controller (default)": "跟随控制器（默认）",
  "Local: Enabled": "本地启用",
  "Local: Disabled": "本地禁用",
  "Default (Enabled)": "默认（启用）",
  "Default (Disabled)": "默认（禁用）",
  Enabled: "启用",
  Disabled: "禁用",
  "NetQMon Agent": "NetQMon 代理",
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
  "Public IP discovery": "公网 IP 探测",
  "Periodically discover the gateway WAN IP for Controller map geolocation. Runs hourly and bypasses system proxies.":
    "每小时探测一次网关公网 IP，用于控制器地图定位（绕过系统代理）。关闭后不再探测和上报。",
  "Public IP lookup URLs": "公网 IP 探测地址",
  "Optional comma- or space-separated echo URLs tried in order. Leave empty to use built-in defaults. Plain http:// is only allowed for loopback or private hosts.":
    "可选，逗号或空格分隔的多个探测 URL（按顺序尝试）。留空使用内置默认地址；仅回环或私网主机允许使用 http://。",
  "Enter one or more absolute HTTP or HTTPS URLs separated by commas or spaces.":
    "请输入一个或多个以逗号或空格分隔的绝对 HTTP 或 HTTPS URL。",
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
  "Interface capacity overrides (JSON)": "接口链路容量覆盖（JSON）",
  "Optional JSON object mapping interface names to link capacity in bit/s (64000–9007199254740991). Required for multi-port br-lan bridges or Wi-Fi VAPs (such as phy0-ap0) whose physical link speed cannot be auto-detected.":
    "可选的 JSON 对象，将接口名映射为链路容量（单位 bit/s，范围 64000–9007199254740991）。用于多端口 br-lan 网桥或 Wi-Fi VAP（如 phy0-ap0）等无法自动探测物理速率的接口。",
  "Enter a JSON object mapping valid interface names (1–15 chars, no slash) to integer capacities between 64000 and 9007199254740991 bit/s.":
    "请输入有效的 JSON 对象，键为合法接口名（1–15 字符且不含斜杠），值为 64000 到 9007199254740991 之间的整数 bit/s。",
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

function label(en, cn) {
  return isZh() ? cn : _(en);
}

function numberOption(section, tab, name, title, description, def, min, max) {
  var o = section.taboption(tab, form.Value, name, title);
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
    m.description = label(
      "Leave quality settings at their default or empty to follow Controller settings or Agent defaults. Explicit local values take priority and override the Controller.",
      "网络质量选项通常保留“跟随控制器（默认）”、默认项或留空即可。本地显式指定的值优先级更高，会覆盖控制器设置。",
    );

    s = m.section(form.NamedSection, "main", "agent", t("Advanced"));
    s.addremove = false;
    s.tab("flows", label("Flows & reporting", "连接与上报"));
    s.tab("sampling", label("Sampling & counters", "采样与计数"));
    s.tab("policy", label("Policy", "策略控制"));
    s.tab("quality", t("Network quality"));
    s.tab("targets", label("Probe rules", "探测规则"));
    s.tab("limits", label("Quality limits", "质量参数"));
    s.tab("maintenance", label("Maintenance", "诊断与更新"));

    numberOption(
      s,
      "flows",
      "poll_interval_ms",
      t("Poll interval (ms)"),
      t("BPF flow map polling interval."),
      1000,
      1,
    );
    numberOption(
      s,
      "flows",
      "batch_interval_ms",
      t("Batch interval (ms)"),
      t("Telemetry batch submission interval."),
      1000,
      1,
    );
    numberOption(
      s,
      "flows",
      "max_flows",
      t("Maximum flows"),
      t("Maximum concurrent tracked network flows."),
      65536,
      1,
    );
    numberOption(
      s,
      "flows",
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
      "flows",
      "tcp_idle_timeout_seconds",
      t("TCP idle timeout (seconds)"),
      t("Idle timeout before completing TCP flows."),
      120,
      1,
    );
    numberOption(
      s,
      "flows",
      "udp_idle_timeout_seconds",
      t("UDP idle timeout (seconds)"),
      t("Idle timeout before completing UDP flows."),
      30,
      1,
    );

    o = s.taboption(
      "flows",
      form.Flag,
      "public_address_enabled",
      t("Public IP discovery"),
    );
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Periodically discover the gateway WAN IP for Controller map geolocation. Runs hourly and bypasses system proxies.",
    );

    o = s.taboption(
      "flows",
      form.Value,
      "public_address_url",
      t("Public IP lookup URLs"),
    );
    o.rmempty = true;
    o.depends("public_address_enabled", "1");
    o.placeholder = "https://api.ipify.org, https://ifconfig.me/ip";
    o.description = t(
      "Optional comma- or space-separated echo URLs tried in order. Leave empty to use built-in defaults. Plain http:// is only allowed for loopback or private hosts.",
    );
    o.validate = function (section, value) {
      if (!value || !value.trim()) return true;
      var urls = value
        .trim()
        .split(/[\s,]+/)
        .filter(Boolean);
      if (
        urls.length &&
        urls.every(function (url) {
          return /^https?:\/\/[^/\s]+/.test(url);
        })
      )
        return true;
      return t(
        "Enter one or more absolute HTTP or HTTPS URLs separated by commas or spaces.",
      );
    };

    o = s.taboption(
      "sampling",
      form.Flag,
      "sample_enabled",
      t("Packet sampling"),
    );
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Capture bounded raw network payload for memory-only Collector DPI. Payload is never persisted.",
    );

    numberOption(
      s,
      "sampling",
      "sample_max_packets_per_direction",
      t("Packets per direction"),
      t("Maximum sampled packets in each direction."),
      4,
      1,
      32,
    );
    numberOption(
      s,
      "sampling",
      "sample_max_bytes_per_packet",
      t("Sample bytes per packet"),
      t("Maximum bytes copied from one IP packet."),
      1024,
      1,
      4096,
    );
    numberOption(
      s,
      "sampling",
      "sample_max_bytes_per_flow",
      t("Sample bytes per flow"),
      t("Total sample byte budget shared by both directions."),
      4096,
      1,
      65536,
    );

    o = s.taboption(
      "sampling",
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
      "sampling",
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
      "sampling",
      "interface_counter_max_unaccounted_ratio",
      t("Counter sanity max ratio"),
      t(
        "Warn when interface bytes exceed captured flow bytes by more than this ratio.",
      ),
      4,
      1,
    );

    o = s.taboption(
      "policy",
      form.Value,
      "policy_ws_url",
      t("Policy WebSocket URL"),
    );
    o.rmempty = true;
    o.placeholder = "wss://controller.example/v1/agent/policies/stream";
    o.description = t(
      "Optional override for the policy connection; leave empty to derive it from the Controller address.",
    );

    o = s.taboption(
      "policy",
      form.Flag,
      "allow_insecure_policy_ws",
      t("Allow unencrypted policy WebSocket"),
    );
    o.default = "1";
    o.rmempty = false;
    o.description = t(
      "Allow ws:// only for loopback or private IP addresses. Disable this when the Controller provides wss://.",
    );

    o = s.taboption(
      "policy",
      form.Value,
      "policy_interface_capacity_bps",
      t("Interface capacity overrides (JSON)"),
    );
    o.rmempty = true;
    o.placeholder = '{"br-lan":1000000000,"phy0-ap0":300000000}';
    o.description = t(
      "Optional JSON object mapping interface names to link capacity in bit/s (64000–9007199254740991). Required for multi-port br-lan bridges or Wi-Fi VAPs (such as phy0-ap0) whose physical link speed cannot be auto-detected.",
    );
    o.validate = function (section, value) {
      if (!value || !value.trim()) return true;
      try {
        var parsed = JSON.parse(value);
        if (
          parsed !== null &&
          typeof parsed === "object" &&
          !Array.isArray(parsed)
        ) {
          var keys = Object.keys(parsed);
          var valid = keys.every(function (iface) {
            var cap = parsed[iface];
            return (
              iface.length >= 1 &&
              iface.length <= 15 &&
              iface.indexOf("/") === -1 &&
              iface.indexOf("\0") === -1 &&
              typeof cap === "number" &&
              Number.isInteger(cap) &&
              cap >= 64000 &&
              cap <= 9007199254740991
            );
          });
          if (valid) return true;
        }
      } catch (e) {
        // Fall through to localized validation error.
      }
      return t(
        "Enter a JSON object mapping valid interface names (1–15 chars, no slash) to integer capacities between 64000 and 9007199254740991 bit/s.",
      );
    };

    o = s.taboption(
      "policy",
      form.Flag,
      "policy_client_total_enabled",
      t("Client total limit backend"),
    );
    o.default = "0";
    o.rmempty = false;
    o.description = t(
      "Requires the matching netqmon-agent-priority package. The Agent checks topology and existing rules before enabling this backend.",
    );

    o = s.taboption(
      "policy",
      form.Flag,
      "policy_application_endpoint_cache_enabled",
      t("Cache blocked application endpoints"),
    );
    o.default = "0";
    o.rmempty = false;
    o.description = t(
      "Blocks reconnects before identification, but may also block other applications using the same destination IP and port.",
    );

    o = s.taboption(
      "maintenance",
      form.Flag,
      "diagnostics_enabled",
      t("Agent diagnostics"),
    );
    o.default = "0";
    o.rmempty = false;
    o.description = t("Expose internal agent diagnostics for troubleshooting.");

    o = s.taboption("maintenance", form.ListValue, "log_level", t("Log level"));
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

    o = s.taboption(
      "maintenance",
      form.ListValue,
      "update_channel",
      t("Update channel"),
    );
    o.value("stable", t("Stable"));
    o.value("beta", t("Beta"));
    o.default = "stable";
    o.rmempty = false;
    o.description = t(
      "Select the release channel used when checking for Agent updates.",
    );

    function setting(tab, type, key, title, en, cn) {
      var option = s.taboption(tab, type, key, t(title));
      option.rmempty = true;
      option.description = label(en, cn);
      return option;
    }

    function controllerToggle(tab, key, title, en, cn) {
      var option = setting(tab, form.ListValue, key, title, en, cn);
      option.value("", t("Follow Controller (default)"));
      option.value("1", t("Local: Enabled"));
      option.value("0", t("Local: Disabled"));
    }

    function localToggle(tab, key, title, defaultEnabled, en, cn) {
      var option = setting(tab, form.ListValue, key, title, en, cn);
      option.value(
        "",
        t(defaultEnabled ? "Default (Enabled)" : "Default (Disabled)"),
      );
      option.value("1", t("Enabled"));
      option.value("0", t("Disabled"));
    }

    controllerToggle(
      "quality",
      "quality_enabled",
      "Network quality",
      "Turn off to stop both passive observation and active probes.",
      "总开关。关闭后停止被动观测和主动探测。",
    );
    localToggle(
      "quality",
      "quality_remote_config_enabled",
      "Accept Controller quality settings",
      true,
      "Enabled by default. Disable to manage quality entirely on this router.",
      "默认接受控制器下发的设置。仅需在路由器上管理网络质量时可关闭。",
    );
    controllerToggle(
      "quality",
      "quality_passive_enabled",
      "Passive observation",
      "Measure existing traffic without sending probes. Enabled by default.",
      "默认开启。根据现有流量统计连接质量，不额外发包。",
    );
    controllerToggle(
      "quality",
      "quality_active_enabled",
      "Active probes",
      "Off by default. Enable and confirm targets in the Controller to send periodic probes.",
      "默认关闭。开启后会定期发包，请在控制器中添加并确认探测目标。",
    );
    controllerToggle(
      "quality",
      "quality_deep_enabled",
      "Deep observation",
      "Requires passive observation and Agent support. Enable for more detailed connection metrics.",
      "需要开启被动观测且 Agent 支持。需要更详细的连接指标时开启。",
    );
    controllerToggle(
      "quality",
      "quality_retransmission_enabled",
      "Retransmission estimates",
      "Requires deep observation. Estimate TCP retransmissions for troubleshooting.",
      "依赖深度观测。排查 TCP 连接异常时可开启重传估算。",
    );
    controllerToggle(
      "quality",
      "quality_congestion_enabled",
      "Congestion analysis",
      "Requires active probes and a confirmed target. Set link capacities under Quality limits.",
      "需要主动探测和已确认的目标。在“质量参数”中填写上下行带宽，便于分析拥塞。",
    );

    localToggle(
      "targets",
      "quality_allow_external_targets",
      "Allow public probe targets",
      true,
      "Public addresses are allowed by default. Disable to block public probes.",
      "默认允许探测公网地址。关闭后禁止向公网目标发包。",
    );
    localToggle(
      "targets",
      "quality_dns_tcp_fallback",
      "Retry truncated DNS responses over TCP",
      false,
      "Off by default. Enable if the resolver truncates UDP replies.",
      "默认关闭。若 DNS 服务器截断 UDP 响应，可开启 TCP 重试。",
    );
    setting(
      "targets",
      form.Value,
      "quality_source_address",
      "Probe source IP",
      "Leave empty for automatic selection. Otherwise use an IP assigned to this router.",
      "留空自动选择。需要固定来源时填写路由器已有的本机 IP，地址族须与目标一致。",
    ).datatype = "ipaddr(nomask)";

    function list(key, title, en, cn, example) {
      var option = setting("targets", form.Value, key, title, en, cn);
      option.placeholder = example;
      option.validate = function (section, value) {
        if (!value) return true;
        var objects = key === "quality_targets";
        try {
          var items = JSON.parse(value);
          if (
            Array.isArray(items) &&
            items.every(function (item) {
              return objects
                ? item !== null &&
                    typeof item === "object" &&
                    !Array.isArray(item)
                : typeof item === "string";
            })
          )
            return true;
        } catch (e) {
          // Show the same localized hint for invalid JSON and invalid item types.
        }
        return objects
          ? label(
              "Enter a JSON array of target objects.",
              "请输入由目标对象组成的 JSON 数组。",
            )
          : label(
              "Enter a JSON array of strings.",
              "请输入由字符串组成的 JSON 数组。",
            );
      };
    }
    list(
      "quality_targets",
      "Local targets (JSON array)",
      "Leave empty to use Controller targets. A local list replaces them. Enabling a target authorizes requests to it.",
      "留空使用控制器目标。填写后将替换整份目标列表，启用目标即授权向其发包。",
      '[{"id":"gw","host":"upstream-gateway.invalid","method":"icmp","family":"ipv4","enabled":false}]',
    );
    list(
      "quality_allowed_wans",
      "Allowed WAN interfaces (JSON array)",
      "Restrict interface sampling and probes to device names. Targets must explicitly select a listed device.",
      "限制接口采样和探测出口。填入设备名后，目标必须明确指定列表中的设备。",
      '["pppoe-wan"]',
    );
    list(
      "quality_allowed_methods",
      "Allowed methods (JSON array)",
      "Leave empty for all methods. Choose from icmp, dns, tcp and https.",
      "留空允许全部方法。可选 icmp、dns、tcp 和 https。",
      '["icmp","dns"]',
    );
    list(
      "quality_allowlist",
      "Allowed IP addresses (JSON array)",
      "Leave empty for automatic gateway and system DNS probes. If set, only listed IPs are allowed, including presets and public targets.",
      "上游网关和系统 DNS 预设默认放行，通常留空。填写后仅允许列表中的 IP，预设和公网目标也必须列出。",
      '["192.168.1.1","127.0.0.1"]',
    );
    list(
      "quality_denylist",
      "Denied IP addresses (JSON array)",
      "Block these exact IPs even for presets and allowed addresses.",
      "禁止探测指定 IP。优先于允许列表和自动预设。",
      '["192.168.1.10"]',
    );
    list(
      "quality_locked_fields",
      "Locked fields (JSON array)",
      "Prevent Controller changes to these fields. Use field names without the quality_ prefix. Explicit local values are already locked.",
      "阻止控制器修改指定字段。填写不含 quality_ 前缀的字段名，已设置本地值的字段无需重复锁定。",
      '["active_enabled","targets"]',
    );

    function limit(key, title, datatype, placeholder, en, cn) {
      var option = setting("limits", form.Value, key, title, en, cn);
      option.datatype = datatype;
      option.placeholder = placeholder;
    }
    limit(
      "quality_upload_bps",
      "Upload capacity (bit/s)",
      "uinteger",
      "20000000",
      "Enter the sustained upload rate for congestion analysis. 20 Mbps is 20000000 bit/s.",
      "用于拥塞分析，填写稳定上行带宽。20 Mbps 填 20000000，不会设置限速。",
    );
    limit(
      "quality_download_bps",
      "Download capacity (bit/s)",
      "uinteger",
      "100000000",
      "Enter the sustained download rate for congestion analysis. 100 Mbps is 100000000 bit/s.",
      "用于拥塞分析，填写稳定下行带宽。100 Mbps 填 100000000，不会设置限速。",
    );
    limit(
      "quality_max_concurrent_probes",
      "Concurrent probes (1–4)",
      "range(1,4)",
      "4",
      "Default 4. Reduce simultaneous requests on low-power routers. Busy probes may be skipped.",
      "默认 4。低性能设备可调低并发数，繁忙时会跳过部分探测。",
    );
    limit(
      "quality_max_targets",
      "Maximum targets (1–8)",
      "range(1,8)",
      "8",
      "Default 8. Only the first targets up to this limit are used from the Controller.",
      "默认 8。超出上限时仅采用控制器列表中靠前的目标。",
    );
    limit(
      "quality_max_probe_streams",
      "Maximum probe streams (1–32)",
      "range(1,32)",
      "16",
      "Default 16. Each target and method pair uses one stream. The smaller target or stream limit applies.",
      "默认 16。每个目标与方法的组合占一个探测流，实际数量取目标上限与探测流上限的较小值。",
    );
    limit(
      "quality_queue_max_bytes",
      "Quality queue limit (bytes)",
      "range(4096,1048576)",
      "1048576",
      "Buffer 4096–1048576 bytes of quality reports while disconnected. Default 1 MiB.",
      "断线时暂存质量报告，范围 4096–1048576 字节，默认 1 MiB。",
    );
    limit(
      "quality_timeout_ms",
      "Probe timeout (ms)",
      "range(200,10000)",
      "2000",
      "200–10000 ms. Caps each probe. When unset, local targets default to 2000 ms and Controller timeouts are preserved.",
      "范围 200–10000 毫秒。填写后限制每次探测的最长等待时间。留空时本地目标默认 2000 毫秒，控制器目标沿用各自设置。",
    );
    limit(
      "quality_handshake_timeout_seconds",
      "TCP handshake timeout (3–30 seconds)",
      "range(3,30)",
      "10",
      "Default 10 seconds. Time to wait before counting a passive TCP handshake as timed out.",
      "默认 10 秒。被动观测等待 TCP 握手完成的时长，超过后记为超时。",
    );
    limit(
      "quality_interface_interval_seconds",
      "Interface sampling interval (seconds)",
      "range(5,60)",
      "5",
      "Read interface and queue counters every 5–60 seconds. Default 5. Longer intervals reduce overhead.",
      "每 5–60 秒读取接口和队列计数，默认 5 秒。调大间隔可降低采样开销。",
    );

    return m.render();
  },
});
