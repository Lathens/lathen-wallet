// TEST host page script: a project site using the shared wallet panel. Records every message the
// page receives so the test can check that no secret ever reaches the site.
window.__msgs = [];
addEventListener("message", function (e) {
  try {
    window.__msgs.push({ origin: e.origin, data: JSON.parse(JSON.stringify(e.data)) });
  } catch (err) {
    window.__msgs.push({ origin: e.origin, data: String(e.data) });
  }
});
window.__events = [];
var connector = XLHWalletConnect.create({ ports: [6499] });
window.__panel = XLHWalletPanel.mount({ connector: connector, permissions: ["view_balances", "propose_transactions"] });
window.__panel.onChange(function (v) { window.__events.push(v); });
window.__proposed = [];
window.__propose = function (action, params, summary) {
  return window.__panel.propose(action, params, summary).then(function (r) { window.__proposed.push(r); return r; });
};
// A site that opens the wallet window itself and talks to it directly (the foreign-site test).
document.getElementById("own-window").addEventListener("click", function () {
  window.__w = window.open(window.SITE_CONFIG.walletOrigin + "/popup.html", "own", "popup");
});
