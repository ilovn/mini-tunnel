import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
import { deploymentCommit } from "./deployment-commit.mjs";
import { createInvite, createNetwork, getNetworkAdminStatus } from "./coordinator.mjs";
import {
  clearLocalData,
  deleteNetwork,
  listNetworks,
  readDraft,
  saveNetwork,
  writeDraft,
} from "./local-store.mjs";

const base = {
  platform: "ubuntu",
  coordinatorUrl: "https://coord.example.net:8443",
  coordinatorMode: "existing",
  networkId: "81af0d3b-be18-4b8f-976e-2b2a37ddfbc9",
  instance: "office",
  arch: "x86_64",
  versionMode: "latest",
  release: "",
  stunServer: "111.206.174.2:3478",
  relayServer: "relay.example.net:42001",
  udpRelayServer: "",
  coordinatorCa: "",
  githubMirrorPrefix: "",
  statusListen: "127.0.0.1:42003",
};
assert.deepEqual(validateConfig(base), {});
assert.match(generateScript(base), /'--arch'[\s\\]+\s+'x86_64'/);
assert.match(generateScript(base), /read -r -s/);
assert.match(
  generateScript(base),
  /'--invite-token-file'[\s\\]+\s+"\$invite_file"/,
);
assert.doesNotMatch(generateScript(base), /test-invite-secret/);
const oneClickScript = generateScript({ ...base, inviteToken: "short-lived-secret" });
assert.match(oneClickScript, /invite_token='short-lived-secret'/);
assert.doesNotMatch(oneClickScript, /Paste one-use invite token/);
assert.doesNotMatch(generateScript(base), /for command in git gh/);
assert.doesNotMatch(generateScript(base), /gh attestation verify/);
assert.match(generateScript(base), /'--platform' 'linux'/);
assert.doesNotMatch(generateScript(base), /'--service-manager' 'pm2'/, "systemd remains the default");
const pm2Script = generateScript({ ...base, serviceManager: "pm2" });
assert.match(pm2Script, /Linux pm2 peer installer/);
assert.match(pm2Script, /'--service-manager'[\s\\]+\s+'pm2'/);
assert.match(pm2Script, /command -v pm2/);
assert.doesNotMatch(pm2Script, /command -v setcap/);
assert.equal(spawnSync("bash", ["-n"], { input: pm2Script, encoding: "utf8" }).status, 0);

const serverBase = {
  role: "both",
  arch: "auto",
  versionMode: "latest",
  release: "",
  coordinatorListen: "127.0.0.1:8443",
  tlsCert: "",
  tlsKey: "",
  setupOrigin: "https://ilovn.github.io",
  relayListen: "127.0.0.1:42001",
  udpRelayListen: "127.0.0.1:42003",
  githubMirrorPrefix: "",
};
assert.deepEqual(validateServerConfig(serverBase), {});
const serverScript = generateServerScript(serverBase);
assert.match(serverScript, /install-server\.sh/);
assert.match(serverScript, /download-peer\.sh" --release 'latest'/);
assert.match(serverScript, /'--role'[\s\\]+\s+'both'/);
assert.match(serverScript, /mini-tunnel-server\.XXXXXX/);
assert.match(serverScript, /raw\.githubusercontent\.com\/ilovn\/mini-tunnel/);
assert.doesNotMatch(serverScript, /git init|git fetch|git checkout/);
assert.doesNotMatch(serverScript, /relay-ticket-key.{0,40}[A-Za-z0-9_-]{40,}/);
assert.equal(spawnSync("bash", ["-n"], { input: serverScript, encoding: "utf8" }).status, 0);
const relayOnlyServerScript = generateServerScript({ ...serverBase, role: "relay" });
assert.match(relayOnlyServerScript, /'--role'[\s\\]+\s+'relay'/);
assert.doesNotMatch(relayOnlyServerScript, /--coordinator-listen/);
const serverMirrorScript = generateServerScript({
  ...serverBase,
  githubMirrorPrefix: "https://ghproxy.net/https://github.com/",
  versionMode: "release",
  release: "v1.2.3",
});
assert.match(serverMirrorScript, /\$\{github_mirror_prefix\}ilovn\/mini-tunnel\/raw/);
assert.match(serverMirrorScript, /--release 'v1\.2\.3'/);
assert.equal(spawnSync("bash", ["-n"], { input: serverMirrorScript, encoding: "utf8" }).status, 0);
assert.deepEqual(
  validateServerConfig({ ...serverBase, role: "coordinator", coordinatorListen: "0.0.0.0:8443" }).tlsCert,
  "非 loopback Coordinator 监听必须配置 TLS 证书和私钥路径",
);
assert.deepEqual(
  validateServerConfig({ ...serverBase, role: "coordinator", coordinatorListen: "0.0.0.0:8443", tlsCert: "/etc/tls/fullchain.pem", tlsKey: "/etc/tls/privkey.pem" }),
  {},
);
assert.ok(validateServerConfig({ ...serverBase, relayListen: "0.0.0.0:70000" }).relayListen);
assert.ok(validateServerConfig({ ...serverBase, relayListen: "relay.example.net:42001" }).relayListen);
assert.ok(validateServerConfig({ ...serverBase, setupOrigin: "https://example.net/path" }).setupOrigin);
assert.match(validateConfig({ ...base, serviceManager: "invalid" }).serviceManager, /Linux 服务管理/);
assert.match(
  generateScript(base),
  /^#!\/usr\/bin\/env bash\nif \[ -z "\$\{BASH_VERSION:-\}" \]; then/m,
);
assert.equal(
  spawnSync("bash", ["-n"], { input: generateScript(base), encoding: "utf8" })
    .status,
  0,
);
const scriptPrefix = generateScript(base).split(
  "\nfor command in git curl",
)[0];
const compatibilityProbe = `${scriptPrefix}\nprintf 'script-arg:%s\\n' "$1"\n`;
const probeDir = await mkdtemp(join(tmpdir(), "mini-tunnel-sh-entry-"));
const probePath = join(probeDir, "generated.sh");
try {
  await writeFile(probePath, compatibilityProbe, { mode: 0o700 });
  const viaSh = spawnSync("/bin/dash", [probePath, "preserved"], {
    encoding: "utf8",
  });
  assert.equal(viaSh.status, 0, viaSh.stderr);
  assert.equal(viaSh.stdout, "script-arg:preserved\n");
  const withoutBash = spawnSync("/bin/dash", [probePath], {
    encoding: "utf8",
    env: { PATH: "/mini-tunnel-test-no-bash" },
  });
  assert.equal(withoutBash.status, 1);
  assert.match(withoutBash.stderr, /This installer requires Bash/);
} finally {
  await rm(probeDir, { recursive: true, force: true });
}
assert.match(
  generateScript({ ...base, coordinatorMode: "custom" }),
  /Source: custom Coordinator/,
);
assert.match(
  generateScript({ ...base, versionMode: "release", release: "v1.2.3" }),
  /'v1\.2\.3'/,
);
const macos = { ...base, platform: "macos", arch: "auto" };
assert.deepEqual(validateConfig(macos), {});
const officialRelayScript = generateScript({
  ...macos,
  coordinatorUrl: "https://mini-tunnel.szxiot.com",
  relayServer: "mini-tunnel.szxiot.com:42001",
});
assert.match(officialRelayScript, /'--relay-server'[\s\\]+\s+'mini-tunnel\.szxiot\.com:42001'/);
for (const manager of ["pm2", "systemd"]) {
  const upgrade = generateScript({
    ...base, platform: "ubuntu", serviceManager: manager, installAction: "upgrade",
    versionMode: "release", release: "v0.3.6",
  });
  assert.match(upgrade, new RegExp(`quick-upgrade-peer\\.sh --manager '${manager}'`));
  assert.doesNotMatch(upgrade, /invite-token|quick-install-peer/);
  assert.equal(spawnSync("bash", ["-n"], { input: upgrade, encoding: "utf8" }).status, 0);
}
assert.throws(() => generateScript({
  ...base, platform: "ubuntu", installAction: "upgrade", versionMode: "latest",
}), /固定发布版本/);

const macUpgradeScript = generateScript({
  platform: "macos",
  installAction: "upgrade",
  instance: "office",
  arch: "auto",
  versionMode: "latest",
});
assert.match(macUpgradeScript, /quick-upgrade-peer-macos\.sh/);
const macUninstallScript = generateScript({ platform: "macos", installAction: "uninstall", instance: "office" });
assert.match(macUninstallScript, /uninstall-peer-macos\.sh --instance 'office'/);
assert.match(macUninstallScript, /--remove-state/);
assert.match(macUninstallScript, /REMOVE-LOCAL-IDENTITY/);
assert.doesNotMatch(macUninstallScript, /remove_state\[@\]/);
assert.match(deploymentCommit, /^[a-f0-9]{40}$/);
for (const script of [generateScript(base), macUpgradeScript, macUninstallScript]) {
  assert.ok(script.includes(`deployment_commit='${deploymentCommit}'`));
  const fetch = script.indexOf('git fetch --quiet --no-tags --depth 1 "$repository_url" "$deployment_commit"');
  const verify = script.indexOf('git rev-parse --verify FETCH_HEAD');
  const checkout = script.indexOf('checkout --quiet --detach "$deployment_commit"');
  const execute = Math.max(script.indexOf("./deploy/quick-"), script.indexOf("./deploy/uninstall-"));
  assert.ok(fetch >= 0 && verify > fetch && checkout > verify && execute > checkout);
  assert.doesNotMatch(script, /git clone/);
}

assert.match(macUpgradeScript, /--release 'latest'/);
assert.match(macUpgradeScript, /preserved/);
assert.doesNotMatch(macUpgradeScript, /invite-token|quick-install-peer\.sh/);
assert.equal(spawnSync("bash", ["-n"], { input: macUpgradeScript, encoding: "utf8" }).status, 0);
const macosScript = generateScript(macos);
assert.match(macosScript, /macOS LaunchDaemon peer installer/);
assert.match(macosScript, /'--platform' 'macos'/);
assert.match(macosScript, /launchctl/);
assert.doesNotMatch(macosScript, /systemctl|\/dev\/net\/tun/);
assert.equal(
  spawnSync("bash", ["-n"], { input: macosScript, encoding: "utf8" }).status,
  0,
);
const windows = { ...base, platform: "windows", arch: "auto" };
assert.match(generateScript({ ...windows, inviteToken: "short-lived-secret" }), /short-lived-secret/);
assert.deepEqual(validateConfig(windows), {});
const windowsScript = generateScript(windows);
assert.match(windowsScript, /Windows Service Control Manager/);
assert.match(windowsScript, /"enableDirectUdpFirewallRule":true/);
assert.match(windowsScript, /DisableDirectUdpFirewallRule/);
assert.match(windowsScript, /Get-NetFirewallRule -PolicyStore PersistentStore/);
assert.match(windowsScript, /Get-NetFirewallApplicationFilter/);
assert.match(windowsScript, /Get-NetFirewallPortFilter/);
assert.match(windowsScript, /-Program \$BinaryPath -Direction Inbound -Protocol UDP -Action Allow -Profile Any/);
assert.match(windowsScript, /Remove-NetFirewallRule -InputObject \$rule/);
assert.match(windowsScript, /if \(\$DirectUdpFirewallRuleCreated\)/);
const installRollback = windowsScript.slice(windowsScript.indexOf("} catch {"));
assert.match(
  installRollback,
  /if \(\$DirectUdpFirewallRuleCreated\) \{\s*try \{ Remove-DirectUdpFirewallRule/,
);
assert.match(windowsScript, /if \(\$Uninstall\) \{ Remove-PeerService; exit 0 \}/);
assert.ok(
  windowsScript.indexOf("$DirectUdpFirewallRuleCreated = Add-DirectUdpFirewallRule") <
    windowsScript.indexOf("Start-Service -Name $ServiceName"),
);
const windowsWithoutFirewall = generateScript({
  ...windows,
  enableDirectUdpFirewallRule: false,
});
assert.match(windowsWithoutFirewall, /"enableDirectUdpFirewallRule":false/);
assert.match(windowsWithoutFirewall, /if \(-not \$Setup\.enableDirectUdpFirewallRule -or \$DisableDirectUdpFirewallRule\)/);
assert.ok(
  validateConfig({ ...windows, enableDirectUdpFirewallRule: "true" })
    .enableDirectUdpFirewallRule,
);
assert.match(windowsScript, /Set-PrivateDirectoryAcl \$TempDir/);
assert.match(windowsScript, /Get-ApiJson "repos\/ilovn\/mini-tunnel\/releases\/tags/);
assert.match(windowsScript, /if \(\$gh\)/);
assert.match(windowsScript, /gh\.Source attestation verify/);
assert.doesNotMatch(windowsScript, /if \(-not \(Get-Command gh/);
assert.match(windowsScript, /windows-service-host --help/);
assert.match(windowsScript, /does not contain the SCM service host yet/);
assert.match(windowsScript, /New-Service/);
assert.match(windowsScript, /wintun\/bin\/arm64\/wintun\.dll/);
assert.match(windowsScript, /Read-Host -Prompt 'Paste one-use invite token \(input hidden\)' -AsSecureString/);
assert.match(windowsScript, /MINI_TUNNEL_COORDINATOR_CA_CERT_FILE = \$sourceCaPath/);
assert.doesNotMatch(windowsScript, /test-invite-secret|\$Rejoin/);
assert.ok(validateConfig({ ...windows, statusListen: "0.0.0.0:42003" }).statusListen);
assert.ok(validateConfig({ ...windows, coordinatorCa: "/etc/ssl/ca.pem" }).coordinatorCa);
assert.deepEqual(validateConfig({ ...windows, coordinatorCa: "C:\\certs\\coord.pem" }), {});
const mirrored = {
  ...base,
  githubMirrorPrefix: "https://ghproxy.net/https://github.com/",
};
assert.deepEqual(validateConfig(mirrored), {});
assert.match(generateScript(mirrored), /MINI_TUNNEL_GITHUB_MIRROR_PREFIX/);
assert.match(generateScript(mirrored), /\$\{github_mirror_prefix\}ilovn\/mini-tunnel\.git/);
assert.match(generateScript(mirrored), /'https:\/\/ghproxy\.net\/https:\/\/github\.com\/'/);
assert.equal(
  spawnSync("bash", ["-n"], {
    input: generateScript(mirrored),
    encoding: "utf8",
  }).status,
  0,
);
assert.ok(
  validateConfig({ ...base, githubMirrorPrefix: "http://ghproxy.net/https://github.com/" })
    .githubMirrorPrefix,
);
assert.ok(
  validateConfig({ ...base, githubMirrorPrefix: "https://ghproxy.net/" })
    .githubMirrorPrefix,
);
assert.ok(
  validateConfig({ ...base, githubMirrorPrefix: "https://user@ghproxy.net/https://github.com/" })
    .githubMirrorPrefix,
);
assert.ok(
  validateConfig({ ...base, versionMode: "release", release: "1.2.3" }).release,
);
assert.equal(
  validateConfig({ ...base, coordinatorUrl: "http://coordinator.example.net" })
    .coordinatorUrl,
  "远程 Coordinator 必须使用 HTTPS",
);
assert.ok(validateConfig({ ...base, coordinatorUrl: "" }).coordinatorUrl);
assert.ok(
  validateConfig({
    ...base,
    coordinatorUrl: "https://user:pass@coord.example.net",
  }).coordinatorUrl,
);
assert.ok(validateConfig({ ...base, networkId: "bad" }).networkId);
assert.ok(validateConfig({ ...base, instance: "../oops" }).instance);
assert.ok(validateConfig({ ...base, arch: "armv7" }).arch);
assert.ok(validateConfig({ ...base, relayServer: "bad host;id" }).relayServer);
assert.ok(
  validateConfig({ ...base, relayServer: "relay.example.net:70000" })
    .relayServer,
);
assert.ok(
  validateConfig({ ...base, coordinatorCa: "$(touch /tmp/x)" }).coordinatorCa,
);
assert.ok(
  validateConfig({ ...base, coordinatorCa: "relative/ca.pem" }).coordinatorCa,
);
assert.throws(() => generateScript({ ...base, networkId: "x" }), /修正配置/);

const requests = [];
const fakeFetch = async (url, options) => {
  requests.push({ url, options, body: JSON.parse(options.body) });
  return { ok: true, json: async () => ({ network_id: base.networkId, admin_token: "admin-secret", invite_token: "invite-secret", expires_in_seconds: 300 }) };
};
await createNetwork("https://coordinator.example/", { name: "test", cidr: "10.77.0.0/24", network_id: base.networkId }, fakeFetch);
await createInvite("https://coordinator.example", base.networkId, "admin-secret", fakeFetch);
await getNetworkAdminStatus("https://coordinator.example", base.networkId, "admin-secret", fakeFetch);
assert.equal(requests[0].url, "https://coordinator.example/v1/networks");
assert.equal(requests[0].body.network_id, base.networkId);
assert.equal(requests[1].url, `https://coordinator.example/v1/networks/${base.networkId}/invites`);
assert.equal(requests[1].body.admin_token, "admin-secret");
assert.equal(requests[2].url, `https://coordinator.example/v1/networks/${base.networkId}/admin/status`);
assert.equal(requests[2].body.admin_token, "admin-secret");

const generatedId = generateNetworkId({
  getRandomValues(bytes) {
    bytes.fill(0);
    return bytes;
  },
});
assert.equal(generatedId, "00000000-0000-4000-8000-000000000000");
{
  const values = new Map();
  const storage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: (key) => values.delete(key),
  };
  assert.equal(writeDraft({ coordinatorUrl: "https://coord.example", networkId: base.networkId, adminToken: "must-not-persist", inviteToken: "also-secret" }, storage), true);
  const draft = readDraft(storage);
  assert.equal(draft.networkId, base.networkId);
  assert.equal("adminToken" in draft, false);
  assert.equal("inviteToken" in draft, false);
  assert.doesNotMatch(values.get("mini-tunnel.setup.draft.v1"), /must-not-persist|also-secret/);

  assert.equal(saveNetwork({ networkId: base.networkId, coordinatorUrl: base.coordinatorUrl, name: "office", adminToken: "explicitly-remembered" }, storage), true);
  assert.equal(listNetworks(storage)[0].adminToken, "explicitly-remembered");
  assert.equal(saveNetwork({ networkId: base.networkId, coordinatorUrl: base.coordinatorUrl, name: "renamed" }, storage), true);
  assert.equal(listNetworks(storage).length, 1);
  assert.equal(listNetworks(storage)[0].adminToken, undefined);
  assert.equal(saveNetwork({ networkId: "another-network", coordinatorUrl: base.coordinatorUrl }, storage), true);
  assert.equal(deleteNetwork("another-network", base.coordinatorUrl, storage), true);
  assert.equal(listNetworks(storage).length, 1);
  assert.equal(clearLocalData(storage), true);
  assert.deepEqual(readDraft(storage), {});
  assert.deepEqual(listNetworks(storage), []);
}
const networkSetup = {
  networkId: generatedId,
  coordinatorUrl: base.coordinatorUrl,
  name: "office mesh",
  cidr: "10.77.0.0/24",
};
assert.deepEqual(validateNetworkSetup(networkSetup), {});
const suggestedCidr = generatePrivateCidr({
  getRandomValues(bytes) {
    bytes.set([4, 5]);
    return bytes;
  },
});
assert.equal(suggestedCidr, "10.5.5.0/24");
assert.equal(validateNetworkSetup({ ...networkSetup, cidr: suggestedCidr }).cidr, undefined);
assert.ok(
  validateNetworkSetup({ ...networkSetup, coordinatorUrl: "" }).coordinatorUrl,
);
const createCommand = generateNetworkCreateCommand(networkSetup);
assert.match(
  createCommand,
  /--network-id '00000000-0000-4000-8000-000000000000'/,
);
assert.match(createCommand, /--cidr '10\.77\.0\.0\/24'/);
assert.ok(validateNetworkSetup({ ...networkSetup, cidr: "8.8.8.0/24" }).cidr);
assert.ok(validateNetworkSetup({ ...networkSetup, cidr: "10.77.0.1/24" }).cidr);
assert.ok(validateNetworkSetup({ ...networkSetup, cidr: "10.77.0.0/31" }).cidr);
const quotedNameCommand = generateNetworkCreateCommand({
  ...networkSetup,
  name: "lab'; touch /tmp/unexpected",
});
assert.match(quotedNameCommand, /'lab'\\''; touch \/tmp\/unexpected'/);
assert.equal(
  spawnSync("bash", ["-n"], { input: createCommand, encoding: "utf8" }).status,
  0,
);
const siteHtml = await readFile(new URL("./index.html", import.meta.url), "utf8");
const appSource = await readFile(new URL("./app.mjs", import.meta.url), "utf8");
assert.match(siteHtml, /id="reveal-admin-token"/);
assert.match(siteHtml, /id="copy-admin-token"/);
assert.match(siteHtml, /id="online-generate-upgrade"/);
assert.match(siteHtml, /id="online-generate-uninstall"/);
assert.match(siteHtml, /id="relayServer"[\s\S]*?value="mini-tunnel\.szxiot\.com:42001"/);
assert.match(siteHtml, /docs\/troubleshooting\.md/);
assert.match(siteHtml, /id="copy-network-id"/);
assert.match(appSource, /navigator\.clipboard\.writeText\(token\)/);
assert.match(appSource, /Coordinator 找不到这个网络/);
assert.match(appSource, /input\.type = reveal \? "text" : "password"/);
assert.match(appSource, /installAction: "upgrade"/);
assert.match(appSource, /Coordinator、网络 ID、Relay 参数/);
assert.match(appSource, /installAction: "uninstall"/);
assert.match(appSource, /UDP 被阻断或 NAT 无法直连时/);
for (const archive of [
  "mini-tunnel-macos-x86_64.tar.gz",
  "mini-tunnel-macos-aarch64.tar.gz",
  "mini-tunnel-windows-x86_64.zip",
  "mini-tunnel-windows-aarch64.zip",
]) {
  assert.ok(siteHtml.includes(`/releases/latest/download/${archive}`), archive);
}
assert.match(siteHtml, /Windows · Service Control Manager/);
assert.match(siteHtml, /Beta · 待新版发行/);
assert.match(siteHtml, /id="windows-firewall-option"/);
assert.match(siteHtml, /id="enableDirectUdpFirewallRule" type="checkbox" checked/);
assert.match(siteHtml, /id="server-form"/);
assert.match(siteHtml, /id="server-role"/);
assert.match(appSource, /generateServerScript/);
console.log("site generator tests passed");
