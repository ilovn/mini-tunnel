import {
  generateNetworkCreateCommand,
  generateNetworkId,
  generatePrivateCidr,
  generateScript,
  validateConfig,
  validateNetworkSetup,
} from "./generator.mjs";
import { createInvite, createNetwork } from "./coordinator.mjs";

const $ = (id) => document.getElementById(id);
const form = $("config-form");
const ids = [
  "platform",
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
  $("platform-help").textContent = isMacOS
    ? "需要 macOS、管理员权限和 TUN 支持"
    : isWindows
      ? "需要 Windows 10+、管理员 PowerShell 和 Wintun；默认配置应用级 UDP 入站规则"
      : "需要 systemd 247+ 和 TUN 设备";
  $("windows-firewall-option").classList.toggle("hidden", !isWindows);
  $("online-generate-upgrade").classList.toggle("hidden", !isMacOS);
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
      : "签名验证 · 安全安装 · systemd 托管";
  $("result-platform-help").textContent = isMacOS
    ? "下载到目标 macOS 设备后，以管理员权限运行。"
    : isWindows
      ? "下载 PowerShell 脚本，在管理员终端检查后运行。"
      : "下载到目标 Linux 服务器后按说明运行。";
  $("result-prerequisites").textContent = isMacOS
    ? "运行前请检查脚本。目标 Mac 需安装 git、支持 attestation verify 的 GitHub CLI（gh）、curl、Python 3、tar 和 gzip，并需管理员权限。"
    : isWindows
      ? "需要管理员 PowerShell 5.1+、支持 attestation verify 的 GitHub CLI（gh），并能访问 GitHub API 与 Wintun 官方下载站。默认添加仅适用于 mini-tunnel.exe 的 UDP 入站规则；可取消上方选项或运行脚本时加 -DisableDirectUdpFirewallRule。"
      : "运行前请检查脚本。目标 Linux 需安装 git、支持 attestation verify 的 GitHub CLI（gh）、curl、Python 3、tar 和 gzip，并启用 systemd 与 TUN。";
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
form.addEventListener("input", () => {
  updatePreview();
  updateNetworkCommand();
  $("copy-network-id").disabled = !$('networkId').value.trim();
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
    $("result").dataset.action = "upgrade";
    $("result").querySelector(".result-title b").textContent = "macOS 覆盖升级脚本已生成";
    $("result-platform-help").textContent = "升级现有实例的预编译二进制；保留设备身份和 LaunchDaemon 配置。";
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
  $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
});
$("copy-button").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("script-output").textContent);
  $("copy-button").textContent = "已复制 ✓";
  setTimeout(() => {
    $("copy-button").textContent = "复制脚本";
  }, 1800);
});
$("download-button").addEventListener("click", () => {
  const blob = new Blob([$("script-output").textContent], {
    type: $("platform").value === "windows" ? "text/plain;charset=utf-8" : "text/x-shellscript;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  const extension = $("platform").value === "windows" ? "ps1" : "sh";
  const actionPrefix = $("result").dataset.action === "upgrade" ? "upgrade-" : "";
  anchor.download = `mini-tunnel-${actionPrefix}${$("platform").value}-${$("instance").value.trim()}.${extension}`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
form.addEventListener("reset", renderErrors);
updatePreview();
updateNetworkCommand();
