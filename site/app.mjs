import {
  generateNetworkCreateCommand,
  generateNetworkId,
  generatePrivateCidr,
  generateServerScript,
  generateScript,
  validateServerConfig,
  validateConfig,
  validateNetworkSetup,
} from "./generator.mjs";
import { createInvite, createNetwork, getNetworkAdminStatus } from "./coordinator.mjs";
import {
  clearLocalData,
  deleteNetwork,
  listNetworks,
  readDraft,
  saveNetwork,
  writeDraft,
} from "./local-store.mjs";

const $ = (id) => document.getElementById(id);
const form = $("config-form");
const ids = [
  "platform",
  "serviceManager",
  "coordinatorUrl",
  "networkId",
  "instance",
  "arch",
  "versionMode",
  "release",
  "stunServer",
  "statusListen",
  "relayServer",
  "udpRelayServer",
  "coordinatorCa",
  "githubMirrorPrefix",
];
const config = () => ({
  ...Object.fromEntries(ids.map((id) => [id, $(id).value.trim()])),
  enableDirectUdpFirewallRule: $("enableDirectUdpFirewallRule").checked,
  coordinatorMode: document.querySelector(
    'input[name="coordinatorMode"]:checked',
  ).value,
});
const renderErrors = (errors) => {
  document.querySelectorAll("[data-error]").forEach((node) => {
    node.textContent = "";
  });
  Object.entries(errors).forEach(([key, message]) => {
    const node = document.querySelector(`[data-error="${key}"]`);
    if (node) node.textContent = message;
  });
};
const updatePreview = () => {
  const value = config();
  const isMacOS = value.platform === "macos";
  const isWindows = value.platform === "windows";
  const isLinux = value.platform === "ubuntu" || value.platform === "systemd";
  const usesPm2 = isLinux && value.serviceManager === "pm2";
  const officialCoordinator = (() => {
    try {
      return new URL(value.coordinatorUrl).origin === "https://mini-tunnel.szxiot.com";
    } catch {
      return false;
    }
  })();
  $("service-manager-field").classList.toggle("hidden", !isLinux);
  $("service-manager-help").textContent = usesPm2
    ? "使用当前部署用户已有的 PM2 daemon；需提前配置开机恢复。root daemon 直接使用 root 权限；非 root 用户需要 CAP_NET_ADMIN 文件能力。"
    : "systemd 负责开机启动和进程重启";
  $("platform-help").textContent = isMacOS
    ? "需要 macOS、管理员权限和 TUN 支持"
    : isWindows
      ? "需要 Windows 10+、管理员 PowerShell 和 Wintun；默认配置应用级 UDP 入站规则"
      : usesPm2
        ? "需要 Linux、已安装并配置开机启动的 PM2、setcap/getcap 和 TUN 设备"
        : "需要 systemd 247+ 和 TUN 设备";
  $("windows-firewall-option").classList.toggle("hidden", !isWindows);
  $("online-generate-upgrade").classList.toggle("hidden", !isMacOS);
  $("online-generate-uninstall").classList.toggle("hidden", !isMacOS);
  $("relay-help").textContent = value.relayServer
    ? officialCoordinator
      ? `官方 TCP Relay 已配置为 ${value.relayServer}，UDP 不可用时可回退到 TLS。`
      : `已配置 Relay ${value.relayServer}；请确认它与此 Coordinator 共用 Relay ticket key。`
    : officialCoordinator
      ? "未配置 Relay；UDP 被阻断或 NAT 无法直连时，对端将无法建连。官方 Relay：mini-tunnel.szxiot.com:42001。"
      : "未配置 Relay；UDP 被阻断或 NAT 无法直连时，对端将无法建连。自建 Coordinator 请填同一部署的 Relay 地址。";
  $("coordinatorCa").placeholder = isWindows
    ? "可选，例如 C:\\mini-tunnel\\coordinator-ca.pem"
    : "可选，例如 /etc/mini-tunnel/coordinator-ca.pem";
  $("coordinator-ca-help").textContent = isWindows
    ? "目标 Windows 主机上已存在的 PEM 文件路径（盘符绝对路径）"
    : "目标服务器上已存在的 PEM 文件路径";
  $("platform-badge").textContent = isMacOS
    ? "签名验证 · 安全安装 · LaunchDaemon 托管"
    : isWindows
      ? "来源验签 · Wintun 校验 · Windows SCM Beta"
      : usesPm2
        ? "签名验证 · PM2 托管 · TUN 文件能力"
        : "签名验证 · 安全安装 · systemd 托管";
  $("result-platform-help").textContent = isMacOS
    ? "下载到目标 macOS 设备后，以管理员权限运行。"
    : isWindows
      ? "下载 PowerShell 脚本，在管理员终端检查后运行。"
      : "下载到目标 Linux 服务器后按说明运行。";
  $("result-prerequisites").textContent = isMacOS
    ? "目标 Mac 需安装 git、curl、Python 3、tar 和 gzip，并需管理员权限。GitHub CLI（gh）可选；安装后会额外验证 Sigstore 来源证明。"
    : isWindows
      ? "需要管理员 PowerShell 5.1+，并能访问 GitHub API 与 Wintun 官方下载站。GitHub CLI（gh）可选；安装后会额外验证 Sigstore 来源证明。默认添加仅适用于 mini-tunnel.exe 的 UDP 入站规则；可取消上方选项或运行脚本时加 -DisableDirectUdpFirewallRule。"
      : usesPm2
        ? "目标 Linux 需安装 git、curl、Python 3、tar、gzip、PM2 和 TUN；PM2 必须由部署用户安装并已配置开机恢复。非 root PM2 用户还需 libcap 工具。gh 可选，装有时会验证 Sigstore 来源证明。"
        : "目标 Linux 需安装 git、curl、Python 3、tar 和 gzip，并启用 systemd 与 TUN。gh 可选；装有支持验签的版本时会验证 Sigstore 来源证明。";
  const documentation = $("platform-doc-link");
  documentation.href = isMacOS
    ? "https://github.com/ilovn/mini-tunnel/blob/main/deploy/macos/README.md"
    : isWindows
      ? "https://github.com/ilovn/mini-tunnel/blob/main/deploy/windows/README.md"
      : "https://github.com/ilovn/mini-tunnel/blob/main/deploy/systemd/README.md";
  documentation.textContent = isMacOS
    ? "阅读 macOS 部署文档 ↗"
    : isWindows
      ? "阅读 Windows 部署文档 ↗"
      : "阅读 Linux 部署文档 ↗";
  $("release-field").classList.toggle(
    "hidden",
    value.versionMode !== "release",
  );
  const ready = !Object.keys(validateConfig(value)).length;
  const targetPlatform = isWindows ? "Windows PowerShell" : "quick-install-peer.sh";
  $("preview-lang").textContent = isWindows ? "POWERSHELL" : "BASH";
  $("preview").innerHTML = ready
    ? '<span class="code-muted"># 预构建版本 · 自动验签</span><br><span class="code-purple">' + targetPlatform +
      (isWindows
        ? ' -File .\\mini-tunnel-' + escapeHtml(value.instance) + '.ps1'
        : ' --platform ' + (isMacOS ? "macos" : "linux") + ' --release ' +
          (value.versionMode === "release" ? escapeHtml(value.release) : "latest")) +
      '<br><span class="code-muted"># 邀请 token 运行时输入</span>'
    : '<span class="code-muted"># 填写 Coordinator 与网络 ID</span><br><span class="code-purple">mini-tunnel</span> <span class="code-blue">peer setup</span><br><span class="code-muted"># token 在运行时安全输入</span>';
};
const updateNetworkCommand = () => {
  const values = {
    networkId: $("networkId").value.trim(),
    coordinatorUrl: $("coordinatorUrl").value.trim(),
    name: $("networkName").value.trim(),
    cidr: $("networkCidr").value.trim(),
    coordinatorCa: $("coordinatorCa").value.trim(),
  };
  const errors = validateNetworkSetup(values);
  $("network-command").textContent = Object.keys(errors).length
    ? "生成网络 UUID 并填写有效的 Coordinator、网络名称和私网网段"
    : generateNetworkCreateCommand(values);
  $("copy-network-command").disabled = Object.keys(errors).length > 0;
  for (const [key, id] of [
    ["name", "networkName"],
    ["cidr", "networkCidr"],
  ]) {
    const error = document.querySelector(`[data-error="${key}"]`);
    if (error) error.textContent = errors[key] || "";
  }
};
const escapeHtml = (value) =>
  value.replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        char
      ],
  );
const draftValues = () => ({
  ...config(),
  networkName: $("networkName").value.trim(),
  networkCidr: $("networkCidr").value.trim(),
});
const saveDraft = () => {
  const saved = writeDraft(draftValues());
  $("local-save-status").textContent = saved
    ? "配置草稿已自动保存在此浏览器（不含管理员密钥）"
    : "浏览器存储不可用，配置草稿未保存";
};
const updateAdminStatusButton = () => {
  $("query-network-status").disabled = !(
    $("coordinatorUrl").value.trim() &&
    $("networkId").value.trim() &&
    $("online-admin-token").value.trim()
  );
};
const clearNetworkStatus = () => {
  $("network-status-panel").classList.add("hidden");
  $("network-status-members").replaceChildren();
  $("network-status-message").textContent = "";
};
const renderNetworkStatus = (status) => {
  $("status-cidr").textContent = status.cidr;
  $("status-member-count").textContent = String(status.member_count);
  $("status-invite-count").textContent = String(status.pending_invite_count);
  const body = $("network-status-members");
  body.replaceChildren();
  for (const member of status.members) {
    const row = document.createElement("tr");
    const deviceCell = document.createElement("td");
    deviceCell.textContent = member.device_id;
    row.append(deviceCell);
    const addressCell = document.createElement("td");
    addressCell.textContent = member.assigned_ipv4;
    row.append(addressCell);
    const candidateCell = document.createElement("td");
    candidateCell.textContent = String(member.candidate_count);
    row.append(candidateCell);

    const endpointsCell = document.createElement("td");
    const endpoints = Array.isArray(member.candidate_addresses)
      ? member.candidate_addresses
      : [];
    if (endpoints.length > 0) {
      const details = document.createElement("details");
      details.className = "network-candidates";
      const summary = document.createElement("summary");
      summary.textContent = `查看 ${endpoints.length} 个地址`;
      details.append(summary);
      const list = document.createElement("ul");
      for (const endpoint of endpoints) {
        const item = document.createElement("li");
        item.textContent = String(endpoint);
        list.append(item);
      }
      details.append(list);
      endpointsCell.append(details);
    } else {
      endpointsCell.textContent = member.candidate_count > 0
        ? "Coordinator 未提供地址明细"
        : "暂无候选地址";
    }
    row.append(endpointsCell);

    const updateCell = document.createElement("td");
    if (member.last_candidate_update_ms > 0) {
      const timestamp = Number(member.last_candidate_update_ms);
      const date = document.createElement("time");
      date.dateTime = new Date(timestamp).toISOString();
      date.textContent = new Date(timestamp).toLocaleString();
      updateCell.append(date);
      const elapsed = Date.now() - timestamp;
      const age = document.createElement("small");
      age.className = "candidate-age";
      age.textContent = elapsed < 0
        ? "节点时钟晚于 Coordinator"
        : elapsed < 60_000
          ? `${Math.max(1, Math.floor(elapsed / 1000))} 秒前上报`
          : elapsed < 3_600_000
            ? `${Math.floor(elapsed / 60_000)} 分钟前上报`
            : `${Math.floor(elapsed / 3_600_000)} 小时前上报`;
      updateCell.append(age);
    } else {
      updateCell.textContent = "尚未上报";
    }
    row.append(updateCell);
    body.append(row);
  }
  if (status.members.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.textContent = "还没有设备加入此网络";
    row.append(cell);
    body.append(row);
  }
  $("network-status-panel").classList.remove("hidden");
};
const refreshNetworkRecords = (selectedKey = "") => {
  const select = $("saved-network");
  const networks = listNetworks();
  select.replaceChildren(new Option("选择本机保存的网络…", ""));
  for (const network of networks) {
    const key = `${network.coordinatorUrl}\n${network.networkId}`;
    const label = `${network.name || "未命名网络"} · ${network.networkId}`;
    select.add(new Option(label, key));
  }
  select.value = selectedKey || "";
  $("delete-network-record").disabled = !select.value;
};
const saveCurrentNetworkRecord = () => {
  const networkId = $("networkId").value.trim();
  const coordinatorUrl = $("coordinatorUrl").value.trim();
  if (!networkId || !coordinatorUrl) {
    $("local-save-status").textContent = "先填写 Coordinator 地址和网络 ID，再保存网络记录。";
    return false;
  }
  const keepSecret = $("remember-admin-token").checked;
  const record = {
    networkId,
    coordinatorUrl,
    name: $("networkName").value.trim(),
    cidr: $("networkCidr").value.trim(),
    coordinatorCa: $("coordinatorCa").value.trim(),
    config: config(),
    ...(keepSecret && $("online-admin-token").value.trim()
      ? { adminToken: $("online-admin-token").value.trim() }
      : {}),
  };
  const saved = saveNetwork(record);
  refreshNetworkRecords(`${coordinatorUrl}\n${networkId}`);
  $("local-save-status").textContent = saved
    ? keepSecret && record.adminToken
      ? "网络记录与管理员密钥已保存在此浏览器。该密钥可被本机浏览器配置文件中的程序读取。"
      : "网络记录已保存在此浏览器；管理员密钥未保存。"
    : "无法写入浏览器本地存储，请检查浏览器设置或可用空间。";
  return saved;
};
const loadSelectedNetwork = () => {
  const [coordinatorUrl, networkId] = $("saved-network").value.split("\n");
  if (!networkId) return;
  const record = listNetworks().find(
    (item) => item.coordinatorUrl === coordinatorUrl && item.networkId === networkId,
  );
  if (!record) return;
  $("coordinatorUrl").value = record.coordinatorUrl || "";
  $("networkId").value = record.networkId || "";
  $("networkName").value = record.name || "";
  $("networkCidr").value = record.cidr || "";
  $("coordinatorCa").value = record.coordinatorCa || "";
  if (record.config) {
    for (const id of ids) {
      if (id !== "networkId" && id !== "coordinatorUrl" && id !== "networkName" && id !== "networkCidr" && id !== "coordinatorCa" && record.config[id] !== undefined) {
        $(id).value = record.config[id];
      }
    }
    if (record.config.coordinatorMode) {
      const radio = document.querySelector(`input[name="coordinatorMode"][value="${record.config.coordinatorMode}"]`);
      if (radio) radio.checked = true;
    }
  }
  const token = record.adminToken || "";
  $("online-admin-token").value = token;
  $("remember-admin-token").checked = Boolean(token);
  $("online-create-invite").disabled = !token;
  $("copy-admin-token").disabled = !token;
  $("copy-network-id").disabled = !record.networkId;
  updateAdminStatusButton();
  clearNetworkStatus();
  updatePreview();
  updateNetworkCommand();
  saveDraft();
  $("local-save-status").textContent = token
    ? "已载入网络与管理员密钥，请只在可信设备上使用。"
    : "已载入网络记录。管理员密钥未保存，请输入后生成邀请。";
};

for (const [id, value] of Object.entries(readDraft())) {
  if (ids.includes(id) && typeof value === "string") $(id).value = value;
  if (["networkName", "networkCidr"].includes(id) && typeof value === "string") $(id).value = value;
  if (id === "enableDirectUdpFirewallRule" && typeof value === "boolean") $(id).checked = value;
  if (id === "coordinatorMode" && typeof value === "string") {
    const radio = document.querySelector(`input[name="coordinatorMode"][value="${value}"]`);
    if (radio) radio.checked = true;
  }
}
refreshNetworkRecords();
form.addEventListener("input", (event) => {
  updatePreview();
  updateNetworkCommand();
  $("copy-network-id").disabled = !$('networkId').value.trim();
  updateAdminStatusButton();
  if (["coordinatorUrl", "networkId"].includes(event.target.id)) clearNetworkStatus();
  saveDraft();
});
form.addEventListener("change", (event) => {
  updatePreview();
  updateNetworkCommand();
  $("copy-network-id").disabled = !$('networkId').value.trim();
  if (event.target.name === "coordinatorMode") {
    const note = $("coordinator-help");
    note.textContent =
      event.target.value === "custom"
        ? "填写自建或私有部署的 Coordinator；私有 CA 可在高级选项指定。"
        : "填写管理员提供的 Coordinator 地址。";
  }
  saveDraft();
});
$("query-network-status").addEventListener("click", async () => {
  const url = $("coordinatorUrl").value.trim();
  const networkId = $("networkId").value.trim();
  const adminToken = $("online-admin-token").value.trim();
  if (!url || !networkId || !adminToken) return;
  clearNetworkStatus();
  const button = $("query-network-status");
  button.disabled = true;
  $("network-status-message").textContent = "正在安全查询 Coordinator…";
  try {
    const status = await getNetworkAdminStatus(url, networkId, adminToken);
    renderNetworkStatus(status);
    $("network-status-message").textContent = "查询完成。候选地址和更新时间已显示；Coordinator 不提供在线心跳，节点在线情况请在节点本机查看 peer status。";
  } catch (error) {
    $("network-status-message").textContent = /unauthorized/i.test(error.message)
      ? "管理员密钥无效，或该密钥不属于当前 Coordinator 和网络。"
      : /HTTP 404/i.test(error.message)
        ? "该 Coordinator 版本尚不支持网络状态查询，需要升级到包含管理员状态接口的版本。"
        : error.message;
  } finally {
    updateAdminStatusButton();
  }
});
$("save-network-record").addEventListener("click", saveCurrentNetworkRecord);
$("saved-network").addEventListener("change", loadSelectedNetwork);
$("delete-network-record").addEventListener("click", () => {
  const [coordinatorUrl, networkId] = $("saved-network").value.split("\n");
  if (!networkId) return;
  deleteNetwork(networkId, coordinatorUrl);
  refreshNetworkRecords();
  $("local-save-status").textContent = "已删除选中的本地网络记录。";
});
$("clear-local-data").addEventListener("click", () => {
  if (!window.confirm("清除本浏览器保存的配置草稿和全部网络记录？")) return;
  clearLocalData();
  $("online-admin-token").value = "";
  $("remember-admin-token").checked = false;
  $("online-create-invite").disabled = true;
  $("copy-admin-token").disabled = true;
  updateAdminStatusButton();
  clearNetworkStatus();
  refreshNetworkRecords();
  $("local-save-status").textContent = "已清除本地配置草稿和网络记录。";
});
$("remember-admin-token").addEventListener("change", () => {
  if (!$("remember-admin-token").checked) {
    const [coordinatorUrl, networkId] = $("saved-network").value.split("\n");
    if (networkId) {
      const current = listNetworks().find((item) => item.networkId === networkId && item.coordinatorUrl === coordinatorUrl);
      if (current) {
        const { adminToken: _removed, ...withoutSecret } = current;
        saveNetwork(withoutSecret);
      }
    }
    $("local-save-status").textContent = "管理员密钥将不会保存在本地记录。点击“保存网络记录”后更新该记录。";
  }
  saveDraft();
});
$("generate-id-button").addEventListener("click", () => {
  $("networkId").value = generateNetworkId();
  $("copy-network-id").disabled = false;
  updatePreview();
  updateNetworkCommand();
});
$("copy-network-id").addEventListener("click", async () => {
  const networkId = $("networkId").value.trim();
  if (!networkId) return;
  await navigator.clipboard.writeText(networkId);
  $("copy-network-id").textContent = "已复制 ✓";
  setTimeout(() => { $("copy-network-id").textContent = "复制 ID"; }, 1800);
});
$("suggest-cidr-button").addEventListener("click", () => {
  $("networkCidr").value = generatePrivateCidr();
  updateNetworkCommand();
  $("online-setup-status").textContent = `已建议网段 ${$("networkCidr").value}；确认后点击“创建网络”。`;
});
$("online-create-network").addEventListener("click", async () => {
  const values = {
    networkId: $("networkId").value.trim() || generateNetworkId(),
    coordinatorUrl: $("coordinatorUrl").value.trim(),
    name: $("networkName").value.trim(),
    cidr: $("networkCidr").value.trim(),
    coordinatorCa: $("coordinatorCa").value.trim(),
  };
  const errors = validateNetworkSetup(values);
  renderErrors(errors);
  if (Object.keys(errors).length) {
    $(Object.keys(errors)[0]).focus();
    return;
  }
  const button = $("online-create-network");
  button.disabled = true;
  $("online-setup-status").textContent = "正在通过 HTTPS 创建网络…";
  try {
    const created = await createNetwork(values.coordinatorUrl, {
      name: values.name,
      cidr: values.cidr,
      network_id: values.networkId,
    });
    $("networkId").value = created.network_id;
    $("copy-network-id").disabled = false;
    $("online-admin-token").value = created.admin_token;
    $("copy-admin-token").disabled = false;
    $("online-create-invite").disabled = false;
    $("online-setup-status").textContent = `网络已创建：${created.network_id}。管理员密钥已填入下方，请先复制保存，再为设备生成邀请。`;
    updateAdminStatusButton();
    saveCurrentNetworkRecord();
    updatePreview();
    updateNetworkCommand();
  } catch (error) {
    if (/cidr overlaps an existing network/i.test(error.message)) {
      const suggestion = generatePrivateCidr();
      $("networkCidr").value = suggestion;
      updateNetworkCommand();
      $("online-setup-status").textContent = `当前网段与已有网络重叠，已建议更换为 ${suggestion}。确认后再次点击“创建网络”。`;
    } else {
      $("online-setup-status").textContent = error.message;
    }
  } finally {
    button.disabled = false;
  }
});
$("online-admin-token").addEventListener("input", (event) => {
  const hasToken = Boolean(event.target.value.trim());
  $("online-create-invite").disabled = !hasToken;
  $("copy-admin-token").disabled = !hasToken;
  updateAdminStatusButton();
  clearNetworkStatus();
});
$("reveal-admin-token").addEventListener("click", (event) => {
  const input = $("online-admin-token");
  const reveal = input.type === "password";
  input.type = reveal ? "text" : "password";
  event.currentTarget.textContent = reveal ? "隐藏" : "显示";
  event.currentTarget.setAttribute("aria-pressed", String(reveal));
});
$("copy-admin-token").addEventListener("click", async () => {
  const token = $("online-admin-token").value.trim();
  if (!token) return;
  await navigator.clipboard.writeText(token);
  $("copy-admin-token").textContent = "已复制 ✓";
  $("online-setup-status").textContent = "管理员密钥已复制。请保存在安全位置，切勿分享给普通节点。";
  setTimeout(() => { $("copy-admin-token").textContent = "复制"; }, 1800);
});
$("online-create-invite").addEventListener("click", async () => {
  const value = config();
  const errors = validateConfig(value);
  renderErrors(errors);
  if (Object.keys(errors).length) {
    $(Object.keys(errors)[0]).focus();
    return;
  }
  const button = $("online-create-invite");
  button.disabled = true;
  $("online-setup-status").textContent = "正在签发仅可使用一次的设备邀请…";
  try {
    const invite = await createInvite(
      value.coordinatorUrl,
      value.networkId,
      $("online-admin-token").value.trim(),
    );
    const script = generateScript({ ...value, inviteToken: invite.invite_token });
    $("script-output").textContent = script;
    $("result").classList.remove("hidden");
    $("result").dataset.type = "peer";
    $("result").dataset.action = "install";
    $("result").querySelector(".result-title b").textContent = "部署脚本已生成";
    $("result-platform-help").textContent = "此文件包含短时有效的一次性邀请。请私下交给目标设备并尽快运行。";
    $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
    $("online-setup-status").textContent = `邀请已签发，${invite.expires_in_seconds} 秒后过期，且只能加入一台设备。每台设备都要单独生成。`;
  } catch (error) {
    if (/network not found/i.test(error.message)) {
      $("online-setup-status").textContent = "Coordinator 找不到这个网络。请确认网络 ID 与管理员密钥来自同一次成功创建；创建成功后不要重新生成 UUID。";
    } else {
      $("online-setup-status").textContent = error.message;
    }
  } finally {
    button.disabled = false;
  }
});
$("online-generate-upgrade").addEventListener("click", () => {
  try {
    const script = generateScript({ ...config(), installAction: "upgrade" });
    $("script-output").textContent = script;
    $("result").classList.remove("hidden");
    $("result").dataset.type = "peer";
    $("result").dataset.action = "upgrade";
    $("result").querySelector(".result-title b").textContent = "macOS 覆盖升级脚本已生成";
    $("result-platform-help").textContent = "仅升级现有实例的预编译二进制；Coordinator、网络 ID、Relay 参数、设备身份和 LaunchDaemon 配置均保留。要换网络，请先生成卸载脚本，再按新网络生成安装脚本。";
    $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) {
    $("online-setup-status").textContent = error.message;
  }
});
$("online-generate-uninstall").addEventListener("click", () => {
  try {
    const script = generateScript({ ...config(), installAction: "uninstall" });
    $("script-output").textContent = script;
    $("result").classList.remove("hidden");
    $("result").dataset.type = "peer";
    $("result").dataset.action = "uninstall";
    $("result").querySelector(".result-title b").textContent = "macOS 卸载脚本已生成";
    $("result-platform-help").textContent = "默认移除 LaunchDaemon 和程序，保留设备身份与本地状态。若要彻底清理，请先在 Coordinator 撤销该设备，再运行脚本时加 --remove-state。";
    $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) {
    $("online-setup-status").textContent = error.message;
  }
});
$("copy-network-command").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("network-command").textContent);
  $("copy-network-command").textContent = "已复制 ✓";
  setTimeout(() => {
    $("copy-network-command").textContent = "复制命令";
  }, 1800);
});
form.addEventListener("submit", (event) => {
  event.preventDefault();
  const value = config();
  const errors = validateConfig(value);
  renderErrors(errors);
  if (Object.keys(errors).length) {
    $(Object.keys(errors)[0]).focus();
    return;
  }
  const script = generateScript(value);
  $("script-output").textContent = script;
  $("result").classList.remove("hidden");
  $("result").dataset.type = "peer";
  $("result").dataset.action = "install";
  $("result").querySelector(".result-title b").textContent = "peer 部署脚本已生成";
  $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
});
const serverConfig = () => ({
  role: $("server-role").value,
  arch: $("server-arch").value,
  versionMode: $("server-version-mode").value,
  release: $("server-release").value.trim(),
  coordinatorListen: $("server-coordinator-listen").value.trim(),
  tlsCert: $("server-tls-cert").value.trim(),
  tlsKey: $("server-tls-key").value.trim(),
  setupOrigin: $("server-setup-origin").value.trim(),
  relayListen: $("server-relay-listen").value.trim(),
  udpRelayListen: $("server-udp-relay-listen").value.trim(),
  githubMirrorPrefix: $("server-github-mirror").value.trim(),
});
const updateServerVisibility = () => {
  const value = serverConfig();
  const coordinator = ["coordinator", "both"].includes(value.role);
  const relay = ["relay", "both"].includes(value.role);
  $("server-coordinator-listen-field").classList.toggle("hidden", !coordinator);
  $("server-setup-origin-field").classList.toggle("hidden", !coordinator);
  $("server-tls-cert-field").classList.toggle("hidden", !coordinator);
  $("server-tls-key-field").classList.toggle("hidden", !coordinator);
  $("server-relay-listen-field").classList.toggle("hidden", !relay);
  $("server-udp-relay-listen-field").classList.toggle("hidden", !relay);
  $("server-release-field").classList.toggle("hidden", value.versionMode !== "release");
  $("server-role-help").textContent = value.role === "both"
    ? "同机部署会生成一个受保护的票据密钥供 Coordinator 与 Relay 共用。"
    : value.role === "coordinator"
      ? "目标机生成 0600 票据密钥文件；将来单独部署 Relay 时需安全传给 Relay 主机。"
      : "目标机从安全提示接收 Coordinator 的票据密钥，不会把密钥写入生成脚本。";
};
$("server-form").addEventListener("input", updateServerVisibility);
$("server-form").addEventListener("change", updateServerVisibility);
$("server-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = serverConfig();
  const errors = validateServerConfig(value);
  $("server-form").querySelectorAll("[data-error]").forEach((node) => { node.textContent = ""; });
  for (const [key, message] of Object.entries(errors)) {
    const node = $("server-form").querySelector(`[data-error="${key}"]`);
    if (node) node.textContent = message;
  }
  if (Object.keys(errors).length) {
    $("server-form").querySelector(`[data-error="${Object.keys(errors)[0]}"]`)?.scrollIntoView({ block: "center" });
    return;
  }
  try {
    $("script-output").textContent = generateServerScript(value);
    $("result").classList.remove("hidden");
    $("result").dataset.type = "server";
    $("result").dataset.action = "server-install";
    $("result").querySelector(".result-title b").textContent = "服务端安装脚本已生成";
    $("result-platform-help").textContent = "下载后在目标 Linux 主机运行；Relay-only 会隐藏提示输入票据密钥。";
    $("result-prerequisites").textContent = "目标机需 Linux/systemd 247+、curl、Python 3、tar、gzip 和 root/sudo。脚本下载固定提交的部署辅助脚本及校验过的预构建二进制，不克隆仓库或编译；已存在的所选 service 会拒绝覆盖。";
    $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) {
    $("server-deploy-help").textContent = error.message;
  }
});
$("copy-button").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("script-output").textContent);
  $("copy-button").textContent = "已复制 ✓";
  setTimeout(() => {
    $("copy-button").textContent = "复制脚本";
  }, 1800);
});
$("download-button").addEventListener("click", () => {
  const isServer = $("result").dataset.type === "server";
  const blob = new Blob([$("script-output").textContent], {
    type: !isServer && $("platform").value === "windows" ? "text/plain;charset=utf-8" : "text/x-shellscript;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  const extension = !isServer && $("platform").value === "windows" ? "ps1" : "sh";
  const actionPrefix = $("result").dataset.action === "upgrade"
    ? "upgrade-"
    : $("result").dataset.action === "uninstall" ? "uninstall-" : "";
  anchor.download = isServer
    ? "mini-tunnel-server-install.sh"
    : `mini-tunnel-${actionPrefix}${$("platform").value}-${$("instance").value.trim()}.${extension}`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
form.addEventListener("reset", renderErrors);
updatePreview();
updateServerVisibility();
updateNetworkCommand();
updateAdminStatusButton();
saveDraft();
