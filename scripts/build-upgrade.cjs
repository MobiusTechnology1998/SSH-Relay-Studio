const fs = require('node:fs');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const archiver = require('archiver');
const { version } = require('../package.json');

// The Windows ZIP and its upgrade must ship the same app.asar.
module.exports = async function buildUpgrade({ outDir, artifactPaths }) {
  if (!artifactPaths.some(file => file.endsWith('-win.zip'))) return [];
  const bundle = path.join(outDir, 'win-unpacked', 'resources', 'app.asar');
  const patch = path.join(outDir, 'SSH-Relay-Studio-' + version + '-patch.zip');
  const zip = archiver('zip', { zlib: { level: 9 } });
  const output = pipeline(zip, fs.createWriteStream(patch));
  zip.append(fs.createReadStream(bundle), { name: 'resources/app.asar' });
  zip.append([
    'SSH Relay Studio ' + version + ' · Windows x64 升级补丁',
    '适用于 1.5.x 或 1.6.x 的解压版和 1.7.0 候选版。初次安装、安装版或单文件版请使用完整包。',
    '1. 在系统托盘中彻底退出 SSH Relay Studio。',
    '2. 在原程序目录备份 resources\\app.asar，使用此压缩包中的同名文件替换它。保留其他文件。',
    '3. 重新启动后检查日志中的版本号。回退时彻底退出再恢复备份。',
    '',
  ].join('\r\n'), { name: 'README.txt' });
  await Promise.all([zip.finalize(), output]);
  return [patch];
};
