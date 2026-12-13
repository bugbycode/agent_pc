import React, { useRef, useState } from 'react';
import { Eye, EyeOff, ShieldCheck, Upload } from 'lucide-react';
import {
  PROXY_PROTOCOL_META,
  ProxyProtocol,
  ProxyServerProfile,
} from '../model/proxyModels';
import { ToggleSwitch } from '../components/ProxyComponents';

interface ServerEditorDialogProps {
  initialProfile: ProxyServerProfile | null;
  onImportCertificate: (
    file: File,
    prefix: 'client' | 'ca'
  ) => Promise<{ path: string; displayName: string; base64Data: string }>;
  onDismiss: () => void;
  onSave: (profile: ProxyServerProfile, connectNow: boolean) => void;
}

function createId(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `srv-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}

export const ServerEditorDialog: React.FC<ServerEditorDialogProps> = ({
  initialProfile,
  onImportCertificate,
  onDismiss,
  onSave,
}) => {
  const [name, setName] = useState(initialProfile?.name ?? 'mTLS 代理节点');
  const [protocol, setProtocol] = useState<ProxyProtocol>(
    initialProfile?.protocol ?? ProxyProtocol.MTLS_MUX
  );
  const [host, setHost] = useState(initialProfile?.host ?? '');
  const [portText, setPortText] = useState(
    String(initialProfile?.port ?? PROXY_PROTOCOL_META[ProxyProtocol.MTLS_MUX].defaultPort)
  );
  const [username, setUsername] = useState(initialProfile?.username ?? '');
  const [password, setPassword] = useState(initialProfile?.password ?? '');
  const [clientCertPath, setClientCertPath] = useState(initialProfile?.clientCertPath ?? '');
  const [clientCertName, setClientCertName] = useState(initialProfile?.clientCertName ?? '');
  const [clientCertBase64, setClientCertBase64] = useState(initialProfile?.clientCertBase64);
  const [clientCertPassword, setClientCertPassword] = useState(
    initialProfile?.clientCertPassword ?? 'changeit'
  );
  const [caCertPath, setCaCertPath] = useState(initialProfile?.caCertPath ?? '');
  const [caCertName, setCaCertName] = useState(initialProfile?.caCertName ?? '');
  const [caCertBase64, setCaCertBase64] = useState(initialProfile?.caCertBase64);
  const [trustAllServerCerts, setTrustAllServerCerts] = useState(
    initialProfile?.trustAllServerCerts ?? false
  );

  const [showPassword, setShowPassword] = useState(false);
  const [showCertPassword, setShowCertPassword] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  const clientCertInputRef = useRef<HTMLInputElement | null>(null);
  const caCertInputRef = useRef<HTMLInputElement | null>(null);

  const handleSelectProtocol = (next: ProxyProtocol) => {
    const oldDefault = String(PROXY_PROTOCOL_META[protocol].defaultPort);
    setProtocol(next);
    if (portText === oldDefault || !portText.trim()) {
      setPortText(String(PROXY_PROTOCOL_META[next].defaultPort));
    }
    setValidationError(null);
  };

  const handleClientCertPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const res = await onImportCertificate(file, 'client');
      setClientCertPath(res.path);
      setClientCertName(res.displayName);
      setClientCertBase64(res.base64Data);
      setValidationError(null);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : '导入客户端证书失败');
    }
  };

  const handleCaCertPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const res = await onImportCertificate(file, 'ca');
      setCaCertPath(res.path);
      setCaCertName(res.displayName);
      setCaCertBase64(res.base64Data);
      setValidationError(null);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : '导入 CA 证书失败');
    }
  };

  const validateAndBuild = (): ProxyServerProfile | null => {
    const cleanHost = host.trim();
    const port = /^\d+$/.test(portText) ? Number(portText) : NaN;
    if (!cleanHost) {
      setValidationError('请输入服务器 IP 地址或域名');
      return null;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setValidationError('端口号必须在 1 - 65535 之间');
      return null;
    }
    if (protocol === ProxyProtocol.MTLS_MUX && !clientCertPath.trim() && !clientCertName.trim()) {
      setValidationError('mTLS 加密隧道需要导入客户端证书 (.p12 / .pfx / .bks)');
      return null;
    }
    return {
      id: initialProfile?.id ?? createId(),
      name: name.trim() || `${PROXY_PROTOCOL_META[protocol].displayName} ${cleanHost}`,
      protocol,
      host: cleanHost,
      port,
      username: username.trim(),
      password,
      clientCertPath,
      clientCertName,
      clientCertPassword,
      clientCertBase64,
      caCertPath,
      caCertName,
      caCertBase64,
      trustAllServerCerts,
      latencyMs: initialProfile?.latencyMs ?? null,
    };
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-xs"
      onClick={onDismiss}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={initialProfile ? '编辑代理服务端' : '添加代理服务端'}
        className="max-h-[90vh] w-full max-w-[540px] overflow-y-auto rounded-[24px] border border-[#334155]/75 bg-[#0F172A] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 className="font-display text-xl font-semibold text-[#F1F5F9]">
          {initialProfile ? '编辑代理服务端' : '添加代理服务端'}
        </h2>

        <div className="mt-4 flex flex-col gap-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-[#94A3B8]">节点名称</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              data-testid="server_name_input"
              className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 text-sm text-[#F1F5F9] outline-none focus:border-[#22D3EE]"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-sm font-semibold text-[#94A3B8]">
              服务端通信协议
            </label>
            <div className="flex flex-wrap gap-2">
              {Object.values(ProxyProtocol).map((item) => {
                const selected = protocol === item;
                return (
                  <button
                    key={item}
                    type="button"
                    onClick={() => handleSelectProtocol(item)}
                    data-testid={`protocol_chip_${item}`}
                    className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      selected
                        ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                        : 'border-[#334155] bg-[#162038] text-[#94A3B8] hover:text-[#F1F5F9]'
                    }`}
                  >
                    {PROXY_PROTOCOL_META[item].displayName}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[#94A3B8]">
              服务器 IP 或域名
            </label>
            <input
              type="text"
              value={host}
              onChange={(e) => {
                setHost(e.target.value);
                setValidationError(null);
              }}
              placeholder="例如 192.168.1.100 或 10.0.2.2"
              data-testid="server_host_input"
              className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 font-mono-tabular text-sm text-[#F1F5F9] placeholder-[#94A3B8]/50 outline-none focus:border-[#22D3EE]"
            />
            <div className="mt-2 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setHost('10.0.2.2')}
                className={`cursor-pointer rounded-lg border px-2.5 py-1 text-xs transition-colors whitespace-nowrap ${
                  host === '10.0.2.2'
                    ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                    : 'border-[#334155] bg-[#162038] text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                10.0.2.2 (模拟器宿主机)
              </button>
              <button
                type="button"
                onClick={() => {
                  if (!host.trim()) setHost('192.168.1.');
                }}
                className={`cursor-pointer rounded-lg border px-2.5 py-1 text-xs transition-colors whitespace-nowrap ${
                  host.startsWith('192.168.')
                    ? 'border-[#22D3EE] bg-[#22D3EE]/15 text-[#22D3EE]'
                    : 'border-[#334155] bg-[#162038] text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                局域网 192.168.x
              </button>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[#94A3B8]">端口</label>
            <input
              type="text"
              inputMode="numeric"
              value={portText}
              onChange={(e) => {
                const val = e.target.value;
                if (/^\d*$/.test(val) && val.length <= 5) {
                  setPortText(val);
                  setValidationError(null);
                }
              }}
              data-testid="server_port_input"
              className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 font-mono-tabular text-sm text-[#F1F5F9] outline-none focus:border-[#22D3EE]"
            />
          </div>

          {protocol === ProxyProtocol.MTLS_MUX ? (
            <div className="flex flex-col gap-2.5 rounded-2xl border border-[#334155]/50 bg-[#162038] p-3.5">
              <div className="text-base font-semibold text-[#22D3EE]">mTLS 双向 SSL 证书配置</div>
              <p className="text-[13px] text-[#94A3B8]">
                支持 .p12 / .pfx (PKCS12) 或 .bks 证书。若服务端使用 .keystore (JKS)，请先用 keytool
                导出为 .p12。
              </p>

              <input
                ref={clientCertInputRef}
                type="file"
                accept=".p12,.pfx,.bks,.keystore,.jks"
                onChange={handleClientCertPick}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => clientCertInputRef.current?.click()}
                data-testid="pick_client_cert_button"
                className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-full border border-[#334155] px-4 py-2 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
              >
                <Upload className="h-[18px] w-[18px] shrink-0" />
                <span className="truncate">
                  {clientCertName
                    ? `已选客户端证书: ${clientCertName}`
                    : '导入客户端证书 (.p12 / .pfx / .bks)'}
                </span>
              </button>

              <div>
                <label className="mb-1 block text-xs font-medium text-[#94A3B8]">
                  证书密码 (默认 changeit)
                </label>
                <div className="relative">
                  <input
                    type={showCertPassword ? 'text' : 'password'}
                    value={clientCertPassword}
                    onChange={(e) => setClientCertPassword(e.target.value)}
                    data-testid="cert_password_input"
                    className="w-full rounded-xl border border-[#334155] bg-[#070C18] py-2.5 pr-10 pl-3.5 text-sm text-[#F1F5F9] outline-none focus:border-[#22D3EE]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowCertPassword(!showCertPassword)}
                    aria-label={showCertPassword ? '隐藏密码' : '显示密码'}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 cursor-pointer text-[#94A3B8] hover:text-[#F1F5F9]"
                  >
                    {showCertPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <input
                ref={caCertInputRef}
                type="file"
                accept=".crt,.cer,.pem"
                onChange={handleCaCertPick}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => caCertInputRef.current?.click()}
                data-testid="pick_ca_cert_button"
                className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-full border border-[#334155] px-4 py-2 text-sm font-medium text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
              >
                <ShieldCheck className="h-[18px] w-[18px] shrink-0" />
                <span className="truncate">
                  {caCertName
                    ? `服务端 CA 证书: ${caCertName}`
                    : '可选：单独导入服务端 CA 证书 (.crt/.cer/.pem)'}
                </span>
              </button>

              <div className="flex items-center justify-between gap-3 pt-1">
                <div className="min-w-0">
                  <div className="text-[15px] text-[#F1F5F9]">允许自签名服务端证书</div>
                  <div className="text-[13px] text-[#94A3B8]">
                    若客户端与服务端证书非同一信任链时开启
                  </div>
                </div>
                <ToggleSwitch
                  checked={trustAllServerCerts}
                  onChange={setTrustAllServerCerts}
                  ariaLabel="允许自签名服务端证书"
                  testId="trust_all_certs_switch"
                />
              </div>
            </div>
          ) : (
            <>
              <div>
                <label className="mb-1 block text-xs font-medium text-[#94A3B8]">
                  用户名（可选，无认证留空）
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  data-testid="server_username_input"
                  className="w-full rounded-xl border border-[#334155] bg-[#070C18] px-3.5 py-2.5 text-sm text-[#F1F5F9] outline-none focus:border-[#22D3EE]"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-[#94A3B8]">密码（可选）</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    data-testid="server_password_input"
                    className="w-full rounded-xl border border-[#334155] bg-[#070C18] py-2.5 pr-10 pl-3.5 text-sm text-[#F1F5F9] outline-none focus:border-[#22D3EE]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? '隐藏密码' : '显示密码'}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 cursor-pointer text-[#94A3B8] hover:text-[#F1F5F9]"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            </>
          )}

          {validationError && (
            <p className="whitespace-pre-wrap text-[13px] text-[#F43F5E]">{validationError}</p>
          )}

          <div className="mt-2 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onDismiss}
              className="cursor-pointer rounded-full px-4 py-2 text-sm font-medium text-[#94A3B8] transition-colors hover:bg-[#1E293B] hover:text-[#F1F5F9]"
            >
              取消
            </button>
            <button
              type="button"
              onClick={() => {
                const built = validateAndBuild();
                if (built) onSave(built, false);
              }}
              data-testid="save_server_button"
              className="cursor-pointer rounded-full border border-[#334155] px-4 py-2 text-sm font-semibold text-[#22D3EE] transition-colors hover:bg-[#1E293B]"
            >
              保存
            </button>
            <button
              type="button"
              onClick={() => {
                const built = validateAndBuild();
                if (built) onSave(built, true);
              }}
              data-testid="save_and_connect_button"
              className="cursor-pointer rounded-full bg-[#22D3EE] px-4 py-2 text-sm font-semibold text-[#070C18] transition-opacity hover:opacity-90"
            >
              保存并代理
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
