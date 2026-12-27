const STORAGE_VERSION = 1;
const DRAFT_KEY = "mini-tunnel.setup.draft.v1";
const NETWORKS_KEY = "mini-tunnel.setup.networks.v1";
const MAX_NETWORKS = 50;

const safeParse = (value, fallback) => {
  try {
    return value ? JSON.parse(value) : fallback;
  } catch {
    return fallback;
  }
};

const storageOrNull = (storage) => {
  try {
    return storage ?? globalThis.localStorage;
  } catch {
    return null;
  }
};

export function readDraft(storage) {
  const target = storageOrNull(storage);
  if (!target) return {};
  try {
    const value = safeParse(target.getItem(DRAFT_KEY), {});
    return value?.version === STORAGE_VERSION && value.draft && typeof value.draft === "object"
      ? value.draft
      : {};
  } catch {
    return {};
  }
}

export function writeDraft(draft, storage) {
  const target = storageOrNull(storage);
  if (!target) return false;
  const { adminToken: _adminToken, inviteToken: _inviteToken, script: _script, ...safeDraft } = draft;
  try {
    target.setItem(DRAFT_KEY, JSON.stringify({ version: STORAGE_VERSION, draft: safeDraft }));
    return true;
  } catch {
    return false;
  }
}

export function listNetworks(storage) {
  const target = storageOrNull(storage);
  if (!target) return [];
  try {
    const value = safeParse(target.getItem(NETWORKS_KEY), {});
    return value?.version === STORAGE_VERSION && Array.isArray(value.networks)
      ? value.networks.filter((item) => item && typeof item === "object" && item.networkId)
      : [];
  } catch {
    return [];
  }
}

export function saveNetwork(network, storage) {
  if (!network?.networkId || !network?.coordinatorUrl) return false;
  const target = storageOrNull(storage);
  if (!target) return false;
  const networks = listNetworks(target).filter(
    (item) => !(item.networkId === network.networkId && item.coordinatorUrl === network.coordinatorUrl),
  );
  networks.unshift({ ...network, updatedAt: Date.now() });
  try {
    target.setItem(NETWORKS_KEY, JSON.stringify({ version: STORAGE_VERSION, networks: networks.slice(0, MAX_NETWORKS) }));
    return true;
  } catch {
    return false;
  }
}

export function deleteNetwork(networkId, coordinatorUrl, storage) {
  const target = storageOrNull(storage);
  if (!target) return false;
  const networks = listNetworks(target).filter(
    (item) => !(item.networkId === networkId && item.coordinatorUrl === coordinatorUrl),
  );
  try {
    target.setItem(NETWORKS_KEY, JSON.stringify({ version: STORAGE_VERSION, networks }));
    return true;
  } catch {
    return false;
  }
}

export function clearLocalData(storage) {
  const target = storageOrNull(storage);
  if (!target) return false;
  try {
    target.removeItem(DRAFT_KEY);
    target.removeItem(NETWORKS_KEY);
    return true;
  } catch {
    return false;
  }
}
