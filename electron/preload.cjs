const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('netrelayDesktop', {
  platform: process.platform,
  isDesktop: true,
});
