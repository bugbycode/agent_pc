const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const rootDir = path.resolve(__dirname, '..');
const mode = process.argv[2] || 'dev';
const extraArgs = process.argv.slice(3);

function runCommand(cmd, args) {
  const res = spawnSync(cmd, args, {
    cwd: rootDir,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  return res.status ?? 1;
}

function runNpmScript(scriptName) {
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  return runCommand(npmCmd, ['run', scriptName]);
}

function printInstallHelp(reason) {
  console.error(`\n[NetRelay] ${reason}\n`);
  console.error('请不要通过 cnpm 或半残的 .store 缓存运行，请按以下步骤在项目目录使用 npm 完整安装：');
  console.error('1) 如存在旧缓存，先清理当前目录的 node_modules 或桌面上的 .store 目录；');
  console.error('2) 如在国内网络环境下载 Electron 较慢或超时，请先设置镜像环境变量：');
  if (process.platform === 'win32') {
    console.error('   CMD:        set ELECTRON_MIRROR=https://npmmirror.com/mirrors/electron/');
    console.error('   PowerShell: $env:ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"');
  } else {
    console.error('   Bash/Zsh:   export ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"');
  }
  console.error('3) 安装桌面构建依赖：');
  console.error('   npm install --no-save electron electron-builder');
  console.error('4) 再次运行预览或打包：');
  console.error('   npm run electron:dev   (或 npm run dist:win / dist:mac / dist:linux)\n');
}

function resolveElectronBinary() {
  try {
    const pkgPath = require.resolve('electron', { paths: [rootDir] });
    const binPath = require(pkgPath);
    if (typeof binPath === 'string' && fs.existsSync(binPath)) {
      return binPath;
    }
    return null;
  } catch {
    return null;
  }
}

function resolveElectronBuilderCli() {
  const candidates = [
    path.join(rootDir, 'node_modules', 'electron-builder', 'cli.js'),
    path.join(rootDir, 'node_modules', 'electron-builder', 'out', 'cli', 'cli.js'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  try {
    return require.resolve('electron-builder/cli.js', { paths: [rootDir] });
  } catch {
    return null;
  }
}

function main() {
  const buildStatus = runNpmScript('build:pc');
  if (buildStatus !== 0) {
    process.exit(buildStatus);
  }

  const electronBin = resolveElectronBinary();
  if (!electronBin) {
    printInstallHelp('未检测到可用的本地 Electron 可执行文件（可能未安装或二进制下载中断）。');
    process.exit(1);
  }

  if (mode === 'dev') {
    const res = spawnSync(electronBin, ['.'], {
      cwd: rootDir,
      stdio: 'inherit',
    });
    process.exit(res.status ?? 0);
  }

  if (mode === 'build') {
    const builderCli = resolveElectronBuilderCli();
    if (!builderCli) {
      printInstallHelp('未检测到本地 electron-builder。');
      process.exit(1);
    }
    const res = spawnSync(process.execPath, [builderCli, ...extraArgs], {
      cwd: rootDir,
      stdio: 'inherit',
    });
    process.exit(res.status ?? 0);
  }

  console.error(`Unknown mode: ${mode}`);
  process.exit(1);
}

main();
