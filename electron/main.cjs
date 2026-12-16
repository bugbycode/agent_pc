const { app, BrowserWindow, Menu, Tray, nativeImage } = require('electron');
const { spawn } = require('node:child_process');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

let mainWindow = null;
let tray = null;
let serverProcess = null;
let serverPort = 0;
let isQuitting = false;

function tryListenPort(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', () => resolve(null));
    srv.listen(port, '127.0.0.1', () => {
      const addr = srv.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : port;
      srv.close(() => resolve(boundPort));
    });
  });
}

async function getStableLocalPort() {
  for (let p = 39300; p <= 39310; p++) {
    const okPort = await tryListenPort(p);
    if (okPort !== null) return okPort;
  }
  const fallback = await tryListenPort(0);
  return fallback ?? 39300;
}

function requestJson(port, method, urlPath) {
  return new Promise((resolve) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
        method,
        timeout: 1500,
      },
      (res) => {
        res.resume();
        resolve(res.statusCode >= 200 && res.statusCode < 300);
      }
    );
    req.on('error', () => resolve(false));
    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });
    req.end();
  });
}

async function waitForServerReady(port, retries = 40) {
  for (let i = 0; i < retries; i++) {
    const ok = await requestJson(port, 'GET', '/api/health');
    if (ok) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('NetRelay 后台代理服务启动超时');
}

async function startEmbeddedDaemon() {
  serverPort = await getStableLocalPort();
  const serverEntry = path.join(__dirname, '..', 'dist-server', 'server.js');
  serverProcess = spawn(process.execPath, [serverEntry], {
    env: {
      ...process.env,
      UV_THREADPOOL_SIZE: process.env.UV_THREADPOOL_SIZE || '32',
      ELECTRON_RUN_AS_NODE: '1',
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(serverPort),
      NETRELAY_DATA_DIR: app.getPath('userData'),
    },
    stdio: 'pipe',
  });

  serverProcess.stdout?.on('data', (chunk) => {
    process.stdout.write(`[netrelay-daemon] ${chunk}`);
  });
  serverProcess.stderr?.on('data', (chunk) => {
    process.stderr.write(`[netrelay-daemon] ${chunk}`);
  });

  await waitForServerReady(serverPort);
}

async function stopEmbeddedDaemon() {
  if (serverPort > 0) {
    // Ensure OS system proxy (Windows registry / macOS networksetup / Linux gsettings)
    // is cleanly restored before terminating the background Node process.
    await requestJson(serverPort, 'POST', '/api/tunnel/stop');
  }
  if (serverProcess && !serverProcess.killed) {
    serverProcess.kill('SIGTERM');
    serverProcess = null;
  }
}

function resolveAppIcon() {
  const iconPath = path.join(__dirname, '..', 'dist', 'assets', 'icon.png');
  const fallbackIcon = path.join(__dirname, '..', 'public', 'assets', 'icon.png');
  const image = nativeImage.createFromPath(iconPath);
  return image.isEmpty() ? nativeImage.createFromPath(fallbackIcon) : image;
}

function createTray() {
  const trayImage = resolveAppIcon().resize({
    width: 18,
    height: 18,
  });

  tray = new Tray(trayImage);
  tray.setToolTip('NetRelay PC 代理客户端');
  const contextMenu = Menu.buildFromTemplate([
    {
      label: '显示 NetRelay 主窗口',
      click: () => {
        if (mainWindow) {
          if (mainWindow.isMinimized()) mainWindow.restore();
          mainWindow.show();
          mainWindow.focus();
        }
      },
    },
    {
      label: '断开系统代理',
      click: () => {
        if (serverPort > 0) {
          void requestJson(serverPort, 'POST', '/api/tunnel/stop');
        }
      },
    },
    { type: 'separator' },
    {
      label: '退出 NetRelay',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(contextMenu);
  tray.on('double-click', () => {
    if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 960,
    minHeight: 680,
    backgroundColor: '#070C18',
    title: 'NetRelay',
    icon: resolveAppIcon(),
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  const devUrl = process.env.NETRELAY_DEV_URL;
  if (devUrl) {
    void mainWindow.loadURL(devUrl);
  } else {
    void mainWindow.loadURL(`http://127.0.0.1:${serverPort}`);
  }

  mainWindow.on('close', (event) => {
    if (!isQuitting && tray) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    if (!process.env.NETRELAY_DEV_URL) {
      await startEmbeddedDaemon();
    }
    createTray();
    createWindow();
  });

  app.on('before-quit', async (event) => {
    if (!isQuitting) {
      isQuitting = true;
      event.preventDefault();
      await stopEmbeddedDaemon();
      app.quit();
    } else {
      await stopEmbeddedDaemon();
    }
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin' && isQuitting) {
      app.quit();
    }
  });

  app.on('activate', () => {
    if (mainWindow) {
      mainWindow.show();
    }
  });
}
