"use strict";
"require view";
"require rpc";
"require ui";
"require poll";

var callStatus = rpc.declare({
  object: "netqmon",
  method: "status",
  expect: { "": {} },
});

var callDoctor = rpc.declare({
  object: "netqmon",
  method: "doctor",
  expect: { "": {} },
});

var callService = rpc.declare({
  object: "netqmon",
  method: "service",
  params: ["action"],
  expect: { "": {} },
});

var callPolicyAction = rpc.declare({
  object: "netqmon",
  method: "policy_action",
  params: ["action"],
  expect: { "": {} },
});

var zh = {
  "Not running": "未运行",
  "%dd %dh %dm": "%d天 %d小时 %d分钟",
  "%dh %dm": "%d小时 %d分钟",
  "%dm": "%d分钟",
  "Doctor has not been run from this page yet.": "尚未从此页面运行诊断。",
  "Agent state": "代理状态",
  "Agent version": "代理版本",
  Uptime: "运行时间",
  PID: "PID",
  "Observation interfaces": "观测接口",
  "Controller URL": "控制器 URL",
  "Policy backend": "策略后端",
  "Priority package": "Priority 软件包",
  "Policy enforcement": "策略执行状态",
  Legacy: "Legacy（传统后端）",
  Priority: "Priority（客户端总限速后端）",
  "Legacy (Priority package missing)": "Legacy（缺少 Priority 软件包）",
  "Legacy (Priority version mismatch)": "Legacy（Priority 版本不匹配）",
  "Not installed": "未安装",
  "Installed (%s, version matched)": "已安装（%s，版本匹配）",
  "Installed (%s, version mismatch)": "已安装（%s，版本不匹配）",
  "Emergency unlocked (disabled)": "已紧急解锁（策略已禁用）",
  "Active (normal)": "正常（启用）",
  "Emergency Unlock": "紧急解锁策略",
  "Resume Policies": "恢复策略执行",
  "Unlocking...": "正在解锁...",
  "Resuming...": "正在恢复...",
  "Emergency unlock will immediately disable and remove NetQmon traffic policy rules and qdiscs on this router. Continue?":
    "紧急解锁将立即禁用并移除本路由器上的 NetQmon 流量策略规则和 qdisc 队列，是否继续？",
  "Policy emergency unlock completed.": "已完成策略紧急解锁。",
  "Policy enforcement resumed.": "已恢复策略执行。",
  "Policy action failed": "策略操作失败",
  "Last startup error": "最近启动错误",
  "Service action failed": "服务操作失败",
  "NetQMon Agent Status": "NetQMon 代理状态",
  Start: "启动",
  Stop: "停止",
  Restart: "重启",
  "Starting...": "正在启动...",
  "Stopping...": "正在停止...",
  "Restarting...": "正在重启...",
  "Running doctor...": "正在运行诊断...",
  "Doctor reported a failure.": "诊断报告失败。",
  "Run Doctor": "运行诊断",
  Doctor: "诊断",
  unknown: "未知",
  running: "运行中",
  stopped: "已停止",
  disabled: "已禁用",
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

function displayValue(value) {
  return value && zh[value] ? t(value) : value;
}

function formatUptime(seconds) {
  seconds = Number(seconds || 0);
  if (!seconds) return t("Not running");

  var days = Math.floor(seconds / 86400);
  var hours = Math.floor((seconds % 86400) / 3600);
  var minutes = Math.floor((seconds % 3600) / 60);

  if (days) return t("%dd %dh %dm").format(days, hours, minutes);
  if (hours) return t("%dh %dm").format(hours, minutes);
  return t("%dm").format(minutes);
}

function row(label, value) {
  return E("tr", {}, [
    E("th", { class: "left", style: "width: 220px" }, label),
    E("td", {}, value || "-"),
  ]);
}

function formatInterfaces(status) {
  var interfaces = Array.isArray(status.interfaces) ? status.interfaces : [];

  if (!interfaces.length && status.interface) interfaces = [status.interface];

  return interfaces.length ? interfaces.join(", ") : "-";
}

function formatPolicyBackend(status) {
  if (status.policy_backend === "priority") return t("Priority");
  if (status.policy_backend_reason === "priority_package_missing")
    return t("Legacy (Priority package missing)");
  if (status.policy_backend_reason === "priority_version_mismatch")
    return t("Legacy (Priority version mismatch)");
  return t("Legacy");
}

function formatPriorityPackage(status) {
  if (!status.priority_installed) return t("Not installed");
  var version = status.priority_version || t("unknown");
  return status.priority_version_match
    ? t("Installed (%s, version matched)").format(version)
    : t("Installed (%s, version mismatch)").format(version);
}

return view.extend({
  load: function () {
    return callStatus();
  },

  render: function (data) {
    var table = E("table", { class: "table" });
    var doctorOutput = E(
      "pre",
      { class: "cbi-section", style: "white-space: pre-wrap" },
      t("Doctor has not been run from this page yet."),
    );
    var serviceButtons = [];
    var policyButtons = [];
    var pendingAction = null;
    var pendingPolicyAction = null;

    var pendingLabels = {
      start: t("Starting..."),
      stop: t("Stopping..."),
      restart: t("Restarting..."),
    };
    var pendingPolicyLabels = {
      unlock: t("Unlocking..."),
      resume: t("Resuming..."),
    };

    function renderStatus(status) {
      table.innerHTML = "";
      table.appendChild(
        row(t("Agent state"), displayValue(status.state || "unknown")),
      );
      table.appendChild(
        row(t("Agent version"), displayValue(status.version || "unknown")),
      );
      table.appendChild(row(t("Uptime"), formatUptime(status.uptime)));
      table.appendChild(row(t("PID"), status.pid ? String(status.pid) : "-"));
      table.appendChild(
        row(t("Observation interfaces"), formatInterfaces(status)),
      );
      table.appendChild(row(t("Controller URL"), status.controller_url || "-"));
      table.appendChild(row(t("Policy backend"), formatPolicyBackend(status)));
      table.appendChild(
        row(t("Priority package"), formatPriorityPackage(status)),
      );
      table.appendChild(
        row(
          t("Policy enforcement"),
          status.policy_emergency_disabled
            ? t("Emergency unlocked (disabled)")
            : t("Active (normal)"),
        ),
      );
      table.appendChild(row(t("Last startup error"), status.last_error || "-"));
    }

    function refreshStatus() {
      return callStatus().then(renderStatus);
    }

    function updatePolicyButtons() {
      for (var i = 0; i < policyButtons.length; i++) {
        var button = policyButtons[i];
        button.disabled = pendingPolicyAction !== null;
        button.textContent =
          pendingPolicyAction === button.getAttribute("data-action")
            ? pendingPolicyLabels[pendingPolicyAction]
            : button.getAttribute("data-label");
        button.classList.toggle(
          "spinning",
          pendingPolicyAction === button.getAttribute("data-action"),
        );
      }
    }

    function policyButton(action, label, css, confirmMessage) {
      var button = E(
        "button",
        {
          class: "btn %s".format(css || "cbi-button"),
          "data-action": action,
          "data-label": label,
          click: function () {
            if (confirmMessage && !window.confirm(confirmMessage)) return;
            pendingPolicyAction = action;
            updatePolicyButtons();

            return callPolicyAction(action)
              .then(function (result) {
                if (!result.ok) {
                  ui.addNotification(
                    null,
                    E(
                      "p",
                      {},
                      result.error ||
                        result.output ||
                        t("Policy action failed"),
                    ),
                    "danger",
                  );
                } else {
                  ui.addNotification(
                    null,
                    E(
                      "p",
                      {},
                      action === "unlock"
                        ? t("Policy emergency unlock completed.")
                        : t("Policy enforcement resumed."),
                    ),
                    "info",
                  );
                }
                return refreshStatus();
              })
              .then(
                function () {
                  pendingPolicyAction = null;
                  updatePolicyButtons();
                },
                function (err) {
                  pendingPolicyAction = null;
                  updatePolicyButtons();
                  throw err;
                },
              );
          },
        },
        label,
      );

      policyButtons.push(button);
      return button;
    }

    function updateServiceButtons() {
      for (var i = 0; i < serviceButtons.length; i++) {
        var button = serviceButtons[i];
        button.disabled = pendingAction !== null;
        button.textContent =
          pendingAction === button.getAttribute("data-action")
            ? pendingLabels[pendingAction]
            : button.getAttribute("data-label");
        button.classList.toggle(
          "spinning",
          pendingAction === button.getAttribute("data-action"),
        );
      }
    }

    function serviceButton(action, label, css) {
      var button = E(
        "button",
        {
          class: "btn %s".format(css || "cbi-button"),
          "data-action": action,
          "data-label": label,
          click: function () {
            pendingAction = action;
            updateServiceButtons();

            return callService(action)
              .then(function (result) {
                if (!result.ok)
                  ui.addNotification(
                    null,
                    E(
                      "p",
                      {},
                      result.error ||
                        result.output ||
                        t("Service action failed"),
                    ),
                    "danger",
                  );
                return refreshStatus();
              })
              .then(
                function () {
                  pendingAction = null;
                  updateServiceButtons();
                },
                function (err) {
                  pendingAction = null;
                  updateServiceButtons();
                  throw err;
                },
              );
          },
        },
        label,
      );

      serviceButtons.push(button);
      return button;
    }

    renderStatus(data || {});
    poll.add(refreshStatus);

    return E("div", { class: "cbi-map" }, [
      E("h2", {}, t("NetQMon Agent Status")),
      E("div", { class: "cbi-section" }, [
        table,
        E("div", { class: "cbi-page-actions" }, [
          serviceButton("start", t("Start"), "cbi-button-apply"),
          " ",
          serviceButton("stop", t("Stop"), "cbi-button-remove"),
          " ",
          serviceButton("restart", t("Restart"), "cbi-button-reload"),
          " ",
          E(
            "button",
            {
              class: "btn cbi-button-action",
              click: function () {
                doctorOutput.textContent = t("Running doctor...");
                return callDoctor().then(function (result) {
                  doctorOutput.textContent = result.output || "";
                  if (!result.ok)
                    ui.addNotification(
                      null,
                      E("p", {}, t("Doctor reported a failure.")),
                      "warning",
                    );
                  return refreshStatus();
                });
              },
            },
            t("Run Doctor"),
          ),
          " ",
          policyButton(
            "unlock",
            t("Emergency Unlock"),
            "cbi-button-remove",
            t(
              "Emergency unlock will immediately disable and remove NetQmon traffic policy rules and qdiscs on this router. Continue?",
            ),
          ),
          " ",
          policyButton("resume", t("Resume Policies"), "cbi-button-apply"),
        ]),
      ]),
      E("h3", {}, t("Doctor")),
      doctorOutput,
    ]);
  },
});
