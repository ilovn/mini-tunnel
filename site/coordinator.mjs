const jsonRequest = async (url, payload, fetchImpl = fetch) => {
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new Error("无法连接 Coordinator；请检查地址、网络和 CORS 配置");
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = body.message || body.error || `HTTP ${response.status}`;
    throw new Error(`Coordinator 请求失败：${message}`);
  }
  return body;
};

export function createNetwork(url, { name, cidr, network_id }, fetchImpl) {
  return jsonRequest(`${url.replace(/\/$/, "")}/v1/networks`, {
    name,
    cidr,
    network_id,
  }, fetchImpl);
}

export function createInvite(url, networkId, adminToken, fetchImpl) {
  return jsonRequest(
    `${url.replace(/\/$/, "")}/v1/networks/${encodeURIComponent(networkId)}/invites`,
    { admin_token: adminToken },
    fetchImpl,
  );
}

export function getNetworkAdminStatus(url, networkId, adminToken, fetchImpl) {
  return jsonRequest(
    `${url.replace(/\/$/, "")}/v1/networks/${encodeURIComponent(networkId)}/admin/status`,
    { admin_token: adminToken },
    fetchImpl,
  );
}
