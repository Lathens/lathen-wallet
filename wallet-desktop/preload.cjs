// The only bridge between the wallet window and the app: fixed calls, plain data, no Electron objects.
const { contextBridge, ipcRenderer } = require("electron");
const call = (name) => (...args) => ipcRenderer.invoke("lathen:" + name, ...args);
const listeners = new Set();
ipcRenderer.on("lathen:event", (e, event, data) => {
  for (const fn of listeners) fn(event, data);
});
const names = ["wallets", "createWallet", "openWallet", "renameWallet", "closeWallet", "settings", "set", "link", "connect", "disconnect", "findTor", "log", "info", "chooseFolder", "saveText", "saveConnector", "openFolder", "deleteChain"];
contextBridge.exposeInMainWorld("lathenDesktop", {
  store: { get: call("get"), put: call("put"), del: call("del") },
  ...Object.fromEntries(names.map((n) => [n, call(n)])),
  on: (fn) => void listeners.add(fn),
});
