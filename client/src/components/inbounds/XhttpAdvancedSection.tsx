import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import type { InboundFormState } from '@/components/inbounds/types';

interface SectionProps {
  form: InboundFormState;
  onChange: (patch: Partial<InboundFormState>) => void;
  isRu: boolean;
}

export function XhttpAdvancedSection({ form, onChange, isRu }: SectionProps) {
  const [splitAddr, setSplitAddr] = useState('');
  const [splitPort, setSplitPort] = useState('443');
  const [splitSni, setSplitSni] = useState('');
  const [splitPath, setSplitPath] = useState('/xhttp-dl');
  const [splitSecurity, setSplitSecurity] = useState<'tls' | 'reality'>('tls');

  const downloadSettingsError = (() => {
    const raw = form.xhttpDownloadSettingsJson.trim();
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return isRu ? 'downloadSettings должен быть JSON-объектом' : 'downloadSettings must be a JSON object';
      }
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : 'Invalid JSON';
    }
  })();

  return (
    <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
      <div className="grid gap-2 sm:grid-cols-3">
        <div className="space-y-1.5">
          <Label>XHTTP Path</Label>
          <Input
            value={form.xhttpPath}
            onChange={(e) => onChange({ xhttpPath: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <Label>XHTTP Host</Label>
          <Input
            value={form.xhttpHost}
            onChange={(e) => onChange({ xhttpHost: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <Label>XHTTP Mode</Label>
          <Select
            value={form.xhttpMode}
            onValueChange={(v) =>
              onChange({ xhttpMode: v as InboundFormState['xhttpMode'] })
            }
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="auto">auto</SelectItem>
              <SelectItem value="packet-up">packet-up</SelectItem>
              <SelectItem value="stream-up">stream-up</SelectItem>
              <SelectItem value="stream-one">stream-one</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <span className="text-[11px] font-medium text-muted-foreground">
          {isRu ? 'Профили XMUX:' : 'XMUX Presets:'}
        </span>
        <div className="flex flex-wrap gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() =>
              onChange({
                xhttpMaxConcurrency: '4-8',
                xhttpMaxConnections: '0',
                xhttpHMaxRequestTimes: '300-600',
                xhttpHMaxReusableSecs: '900-1800',
                xhttpHKeepAlivePeriod: '60',
                xhttpXPaddingBytes: '100-500',
              })
            }
          >
            Mobile / Battery
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() =>
              onChange({
                xhttpMaxConcurrency: '8-16',
                xhttpMaxConnections: '0',
                xhttpHMaxRequestTimes: '100-300',
                xhttpHMaxReusableSecs: '300-600',
                xhttpCMaxReuseTimes: '16-32',
                xhttpXPaddingBytes: '200-1000',
              })
            }
          >
            Anti-DPI Rotation
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() =>
              onChange({
                xhttpMaxConcurrency: '16-32',
                xhttpMaxConnections: '0',
                xhttpHMaxRequestTimes: '800-1200',
                xhttpHMaxReusableSecs: '1800-3000',
                xhttpXPaddingBytes: '100-300',
              })
            }
          >
            High Throughput
          </Button>
        </div>
      </div>
      <div className="grid gap-2 sm:grid-cols-3">
        <div className="space-y-1.5">
          <Label>xmux maxConcurrency</Label>
          <Input
            placeholder="e.g. 16-32"
            value={form.xhttpMaxConcurrency}
            onChange={(e) => onChange({ xhttpMaxConcurrency: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <Label>xmux maxConnections</Label>
          <Input
            placeholder="e.g. 0"
            value={form.xhttpMaxConnections}
            onChange={(e) => onChange({ xhttpMaxConnections: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <Label>xmux hMaxRequestTimes</Label>
          <Input
            placeholder="e.g. 600-900"
            value={form.xhttpHMaxRequestTimes}
            onChange={(e) => onChange({ xhttpHMaxRequestTimes: e.target.value })}
          />
        </div>
      </div>
      <details className="rounded-md border bg-background/40 p-2.5 text-xs">
        <summary className="cursor-pointer font-medium text-muted-foreground select-none">
          {isRu
            ? 'Тонкая настройка XHTTP v26 (xmux, padding, заголовки, downloadSettings)'
            : 'XHTTP v26 Tuning (xmux reuse, scMaxEachPostBytes, padding, headers, downloadSettings)'}
        </summary>
        <div className="mt-3 space-y-3">
          <div className="grid gap-2 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label>cMaxReuseTimes</Label>
              <Input
                placeholder="0"
                value={form.xhttpCMaxReuseTimes}
                onChange={(e) => onChange({ xhttpCMaxReuseTimes: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>hMaxReusableSecs</Label>
              <Input
                placeholder="1800-3000"
                value={form.xhttpHMaxReusableSecs}
                onChange={(e) => onChange({ xhttpHMaxReusableSecs: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>hKeepAlivePeriod (s)</Label>
              <Input
                placeholder="0"
                value={form.xhttpHKeepAlivePeriod}
                onChange={(e) => onChange({ xhttpHKeepAlivePeriod: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>scMaxEachPostBytes</Label>
              <Input
                placeholder="1000000"
                value={form.xhttpScMaxEachPostBytes}
                onChange={(e) => onChange({ xhttpScMaxEachPostBytes: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>scMinPostsIntervalMs</Label>
              <Input
                placeholder="30"
                value={form.xhttpScMinPostsIntervalMs}
                onChange={(e) => onChange({ xhttpScMinPostsIntervalMs: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>scMaxBufferedPosts</Label>
              <Input
                placeholder="30"
                value={form.xhttpScMaxBufferedPosts}
                onChange={(e) => onChange({ xhttpScMaxBufferedPosts: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>scStreamUpServerSecs</Label>
              <Input
                placeholder="20-80"
                value={form.xhttpScStreamUpServerSecs}
                onChange={(e) => onChange({ xhttpScStreamUpServerSecs: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>xPaddingBytes</Label>
              <Input
                placeholder="100-1000"
                value={form.xhttpXPaddingBytes}
                onChange={(e) => onChange({ xhttpXPaddingBytes: e.target.value })}
              />
            </div>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>noGRPCHeader</Label>
              <Switch
                checked={form.xhttpNoGrpcHeader}
                onCheckedChange={(v) => onChange({ xhttpNoGrpcHeader: v })}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>noSSEHeader</Label>
              <Switch
                checked={form.xhttpNoSseHeader}
                onCheckedChange={(v) => onChange({ xhttpNoSseHeader: v })}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label>{isRu ? 'Доп. XHTTP заголовки (JSON)' : 'Custom XHTTP Headers (JSON)'}</Label>
            <Textarea
              rows={2}
              placeholder='{"User-Agent": "Mozilla/5.0"}'
              value={form.xhttpHeadersJson}
              onChange={(e) => onChange({ xhttpHeadersJson: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
        </div>
      </details>
      <details className="rounded-md border bg-background/40 p-2.5 text-xs">
        <summary className="cursor-pointer font-medium text-muted-foreground select-none">
          {isRu
            ? 'Конструктор Split-CDN (XHTTP downloadSettings)'
            : 'Split-CDN Builder (XHTTP downloadSettings)'}
        </summary>
        <div className="mt-2.5 grid gap-2 sm:grid-cols-2">
          <div className="space-y-1">
            <Label>{isRu ? 'CDN / Download адрес' : 'Download Address / CDN Host'}</Label>
            <Input
              placeholder="cdn.example.com"
              value={splitAddr}
              onChange={(e) => setSplitAddr(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label>{isRu ? 'Порт' : 'Port'}</Label>
            <Input
              type="number"
              min={1}
              max={65535}
              placeholder="443"
              value={splitPort}
              onChange={(e) => setSplitPort(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label>SNI</Label>
            <Input
              placeholder="cdn.example.com"
              value={splitSni}
              onChange={(e) => setSplitSni(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label>XHTTP Path</Label>
            <Input
              placeholder="/xhttp-dl"
              value={splitPath}
              onChange={(e) => setSplitPath(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label>Security</Label>
            <Select
              value={splitSecurity}
              onValueChange={(v) => setSplitSecurity(v as 'tls' | 'reality')}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="tls">TLS (CDN)</SelectItem>
                <SelectItem value="reality">Reality</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-end">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!splitAddr.trim()}
              onClick={() => {
                const portNum = Math.max(1, Math.min(65535, Number(splitPort) || 443));
                const sniVal = splitSni.trim() || splitAddr.trim();
                const pathVal = splitPath.trim() || '/';
                const payload: Record<string, unknown> = {
                  address: splitAddr.trim(),
                  port: portNum,
                  network: 'xhttp',
                  security: splitSecurity,
                  xhttpSettings: {
                    path: pathVal,
                    host: sniVal,
                    mode: 'stream-down',
                  },
                };
                if (splitSecurity === 'tls') {
                  payload.tlsSettings = {
                    serverName: sniVal,
                    alpn: ['h2'],
                    fingerprint: form.fingerprint.trim() || 'chrome',
                  };
                } else {
                  payload.realitySettings = {
                    serverName: sniVal,
                    fingerprint: form.fingerprint.trim() || 'chrome',
                    publicKey: form.realityPublicKey.trim(),
                    shortId: form.realityShortIds.split(',')[0]?.trim() || '',
                  };
                }
                onChange({
                  xhttpDownloadSettingsJson: JSON.stringify(payload, null, 2),
                });
              }}
            >
              {isRu ? 'Сгенерировать downloadSettings' : 'Generate downloadSettings JSON'}
            </Button>
          </div>
        </div>
      </details>
      <div className="space-y-1.5">
        <Label>{isRu ? 'XHTTP downloadSettings (JSON, опционально)' : 'XHTTP downloadSettings (JSON, optional)'}</Label>
        <Textarea
          rows={2}
          placeholder='{"address": "...", "port": 443}'
          value={form.xhttpDownloadSettingsJson}
          onChange={(e) => onChange({ xhttpDownloadSettingsJson: e.target.value })}
          className="font-mono text-xs"
        />
        {downloadSettingsError && (
          <p className="text-[11px] text-destructive">{downloadSettingsError}</p>
        )}
      </div>
    </div>
  );
}

export function SockoptSection({ form, onChange, isRu }: SectionProps) {
  return (
    <div className="border-t pt-3 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label>{isRu ? 'Включить streamSettings.sockopt' : 'Enable streamSettings.sockopt'}</Label>
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() =>
              onChange({
                sockoptEnabled: true,
                sockoptTcpFastOpen: true,
                sockoptTcpMptcp: true,
                sockoptTcpCongestion: 'bbr',
                sockoptTcpKeepAliveIdle: '60',
                sockoptTcpKeepAliveInterval: '15',
              })
            }
          >
            Mobile (MPTCP + BBR + TFO)
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() =>
              onChange({
                sockoptEnabled: true,
                sockoptTcpFastOpen: true,
                sockoptTcpMptcp: false,
                sockoptTcpCongestion: 'bbr',
                sockoptTcpKeepAliveIdle: '300',
                sockoptTcpKeepAliveInterval: '30',
              })
            }
          >
            Server (BBR + TFO)
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() => onChange({ sockoptEnabled: false })}
          >
            {isRu ? 'Выкл' : 'Off'}
          </Button>
          <Switch
            checked={form.sockoptEnabled}
            onCheckedChange={(v) => onChange({ sockoptEnabled: v })}
          />
        </div>
      </div>
      {form.sockoptEnabled && (
        <div className="grid gap-2 sm:grid-cols-3">
          <div className="space-y-1.5">
            <Label>SO_MARK</Label>
            <Input
              type="number"
              value={form.sockoptMark}
              onChange={(e) => onChange({ sockoptMark: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>tproxy</Label>
            <Select
              value={form.sockoptTproxy}
              onValueChange={(v) =>
                onChange({ sockoptTproxy: v as InboundFormState['sockoptTproxy'] })
              }
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="off">off</SelectItem>
                <SelectItem value="tproxy">tproxy</SelectItem>
                <SelectItem value="redirect">redirect</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>tcpCongestion</Label>
            <Select
              value={form.sockoptTcpCongestion || 'default'}
              onValueChange={(v) =>
                onChange({ sockoptTcpCongestion: v === 'default' ? '' : v })
              }
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">{isRu ? 'По умолчанию' : 'Default'}</SelectItem>
                <SelectItem value="bbr">bbr</SelectItem>
                <SelectItem value="cubic">cubic</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>interface</Label>
            <Input
              placeholder="eth0"
              value={form.sockoptInterface}
              onChange={(e) => onChange({ sockoptInterface: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>tcpKeepAliveIdle (s)</Label>
            <Input
              type="number"
              placeholder="300"
              value={form.sockoptTcpKeepAliveIdle}
              onChange={(e) => onChange({ sockoptTcpKeepAliveIdle: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>tcpKeepAliveInterval (s)</Label>
            <Input
              type="number"
              placeholder="15"
              value={form.sockoptTcpKeepAliveInterval}
              onChange={(e) => onChange({ sockoptTcpKeepAliveInterval: e.target.value })}
            />
          </div>
          <div className="flex items-center justify-between rounded-lg border px-3 py-2">
            <Label>V6Only</Label>
            <Switch
              checked={form.sockoptV6Only}
              onCheckedChange={(v) => onChange({ sockoptV6Only: v })}
            />
          </div>
          <div className="flex items-center justify-between rounded-lg border px-3 py-2">
            <Label>tcpFastOpen</Label>
            <Switch
              checked={form.sockoptTcpFastOpen}
              onCheckedChange={(v) => onChange({ sockoptTcpFastOpen: v })}
            />
          </div>
          <div className="flex items-center justify-between rounded-lg border px-3 py-2">
            <Label>tcpMptcp</Label>
            <Switch
              checked={form.sockoptTcpMptcp}
              onCheckedChange={(v) => onChange({ sockoptTcpMptcp: v })}
            />
          </div>
        </div>
      )}
    </div>
  );
}
