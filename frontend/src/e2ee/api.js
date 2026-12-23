// Thin client for the /api/e2ee delivery service. fetchImpl is injectable so Node tests can add a cookie jar.
export function createApi(fetchImpl = (...args) => fetch(...args)) {
  async function call(method, path, body) {
    const response = await fetchImpl(path, {
      method,
      credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || `Request failed (${response.status})`);
      error.status = response.status;
      error.data = data;
      throw error;
    }
    return data;
  }

  const chat = (chatId) => `/api/e2ee/chats/${chatId}`;

  // Encrypted files go as raw bytes, not JSON
  async function bytes(method, path, body) {
    const response = await fetchImpl(path, {
      method, credentials: 'same-origin', body,
      headers: body ? { 'Content-Type': 'application/octet-stream' } : {},
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw Object.assign(new Error(data.error || `Request failed (${response.status})`), { status: response.status, data });
    }
    return response;
  }
  return {
    serverKey: () => call('GET', '/api/e2ee/server-key'),
    registerDevice: (signatureKey) => call('POST', '/api/e2ee/devices', { signature_key: signatureKey }),
    listDevices: () => call('GET', '/api/e2ee/devices'),
    revokeDevice: (deviceId) => call('DELETE', `/api/e2ee/devices/${deviceId}`),
    uploadKeyPackages: (deviceId, keyPackages, replace = false) =>
      call('POST', `/api/e2ee/devices/${deviceId}/key-packages`, { key_packages: keyPackages, replace }),
    keyPackageCount: (deviceId) => call('GET', `/api/e2ee/devices/${deviceId}/key-packages/count`),
    welcomes: (deviceId) => call('GET', `/api/e2ee/devices/${deviceId}/welcomes`),
    deleteWelcome: (welcomeId) => call('DELETE', `/api/e2ee/welcomes/${welcomeId}`),
    pendingJoins: (deviceId) => call('GET', `/api/e2ee/devices/${deviceId}/pending-joins`),
    joinRequests: (chatId) => call('GET', `${chat(chatId)}/join-requests`),
    declineJoinRequest: (chatId, requestId) => call('DELETE', `${chat(chatId)}/join-requests/${requestId}`),
    leave: (chatId) => call('POST', `${chat(chatId)}/leave`),
    uploadMedia: (chatId, deviceId, ciphertext) => bytes('POST', `${chat(chatId)}/media?device_id=${deviceId}`, ciphertext)
      .then((r) => r.json()),
    fetchMedia: (chatId, deviceId, mediaId) => bytes('GET', `${chat(chatId)}/media/${mediaId}?device_id=${deviceId}&keep=1`)
      .then(async (r) => new Uint8Array(await r.arrayBuffer())),
    // This device saved it: the server may let its copy go
    mediaReceived: (chatId, deviceId, mediaId) => call('POST', `${chat(chatId)}/media/${mediaId}/received?device_id=${deviceId}`),
    deleteMedia: (chatId, mediaId) => call('POST', `${chat(chatId)}/media/${mediaId}/delete`),
    removalVotes: (chatId) => call('GET', `${chat(chatId)}/removal-votes`),
    startRemovalVote: (chatId, body) => call('POST', `${chat(chatId)}/removal-votes`, body),
    voteYes: (chatId, voteId, body) => call('POST', `${chat(chatId)}/removal-votes/${voteId}/yes`, body),
    voteNo: (chatId, voteId) => call('POST', `${chat(chatId)}/removal-votes/${voteId}/no`),
    departures: (chatId) => call('GET', `${chat(chatId)}/departures`),
    requestDeviceJoin: (chatId, deviceId) => call('POST', `${chat(chatId)}/join-requests`, { device_id: deviceId }),
    claim: (chatId, requestId) => call('POST', `${chat(chatId)}/join-requests/${requestId}/claim`),
    reserveKeyPackage: (chatId, requestId) => call('POST', `${chat(chatId)}/join-requests/${requestId}/key-package`),
    approveJoinRequest: (chatId, requestId, approval) =>
      call('POST', `${chat(chatId)}/join-requests/${requestId}/approve`, approval),
    postCommit: (chatId, body) => call('POST', `${chat(chatId)}/commits`, body),
    // The owner takes back a commit nobody could apply, and everything after it
    undoCommit: (chatId, epoch) => call('POST', `${chat(chatId)}/undo`, { epoch }),
    // The current epoch's public GroupInfo, from which a member's new device joins by itself
    groupInfo: (chatId) => call('GET', `${chat(chatId)}/group-info`),
    publishGroupInfo: (chatId, epoch, groupInfo) => call('PUT', `${chat(chatId)}/group-info`, { epoch, group_info: groupInfo }),
    // ttl: a disappearing message's lifetime, so the server drops its copy then too (devices enforce it themselves)
    postMessage: (chatId, epoch, data, ttl) => call('POST', `${chat(chatId)}/messages`, ttl ? { epoch, data, ttl } : { epoch, data }),
    deleteServerCopy: (chatId, messageId) => call('POST', `${chat(chatId)}/messages/${messageId}/delete`),
    messages: (chatId, after) => call('GET', `${chat(chatId)}/messages?after=${after}`),
    // Friends (contacts.py): codes travel only as their hash (friends.js)
    contacts: () => call('GET', '/api/contacts'),
    friendCode: () => call('GET', '/api/contacts/code'),
    issueFriendCode: (codeHash) => call('POST', '/api/contacts/code', { code_hash: codeHash }),
    revokeFriendCode: () => call('POST', '/api/contacts/code/revoke'),
    previewFriendCode: (codeHash) => call('POST', '/api/contacts/preview', { code_hash: codeHash }),
    redeemFriendCode: (codeHash) => call('POST', '/api/contacts/redeem', { code_hash: codeHash }),
    setFriendProof: (peerId, proof) => call('POST', `/api/contacts/${peerId}/proof`, { proof }),
    removeContact: (peerId) => call('POST', `/api/contacts/${peerId}/remove`),
    // History backup: sealed on this device (backup.js); the server can't open it
    backupInfo: () => call('GET', '/api/account/backup?meta=1'),
    getBackup: () => call('GET', '/api/account/backup'),
    putBackup: (backup) => call('PUT', '/api/account/backup', { backup }),
    deleteBackup: () => call('DELETE', '/api/account/backup'),
  };
}
