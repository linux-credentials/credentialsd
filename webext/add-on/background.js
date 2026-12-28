/**
 * Background script that bridges content script messages
 * to the native messaging host.
 *
 * Works in both Firefox (background script) and Chromium (service worker).
 * ArrayBuffer serialization is handled by the MAIN world content script,
 * so this script simply forwards messages between content and native.
 */

const browserAPI = globalThis.browser || globalThis.chrome;

const HELPER = 'xyz.iinuwa.credentialsd_helper';

function connected(port) {
  console.log('[credentialsd] received connection from content script', port.sender.tab.id);
  const helpers = new Map();
  port.onMessage.addListener((msg) => {
    if (msg.cmd === 'cancel') helpers.get(msg.requestId)?.disconnect();
    else forwardToHelper(msg, port, helpers);
  });
  port.onDisconnect.addListener(() => helpers.forEach((helper) => helper.disconnect()));
}

function forwardToHelper({ requestId, cmd, options = null }, port, helpers) {
  console.debug('[credentialsd] forwarding', cmd, 'to native app');
  const origin = port.sender.origin;
  const topOrigin = new URL(port.sender.tab.url).origin;

  // Disconnecting stops the helper, which makes the portal cancel the request.
  const helper = browserAPI.runtime.connectNative(HELPER);
  helpers.set(requestId, helper);
  helper.onMessage.addListener((response) => {
    console.log('[credentialsd] received from native, forwarding to content');
    helpers.delete(requestId);
    port.postMessage(response);
    helper.disconnect();
  });
  helper.onDisconnect.addListener(() => {
    if (!helpers.delete(requestId)) return;
    const error = helper.error ?? browserAPI.runtime.lastError;
    console.error('[credentialsd] native app disconnected', error?.message);
  });
  helper.postMessage({ requestId, cmd, options, origin, topOrigin });
}

// Listen for connections from content script
console.log('[credentialsd] background script starting');
browserAPI.runtime.onConnect.addListener(connected);
