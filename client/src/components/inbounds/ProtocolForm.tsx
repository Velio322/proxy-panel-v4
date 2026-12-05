import { useState } from 'react';
import { Shield, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import { getApiErrorMessage, inboundsApi } from '@/lib/api';
import { generateSs2022Key, parsePortRange } from '@/lib/core-utils';
import { toast } from '@/hooks/use-toast';
import { useUiStore } from '@/lib/store';
import { SockoptSection, XhttpAdvancedSection } from '@/components/inbounds/XhttpAdvancedSection';
import type { InboundFormState, NetworkType, VlessFlowType } from '@/components/inbounds/types';

interface ProtocolFormProps {
  form: InboundFormState;
  onChange: (patch: Partial<InboundFormState>) => void;
}

const SNIFFING_DEST_TOKENS = ['http', 'tls', 'quic', 'fakedns'] as const;

export function ProtocolForm({ form, onChange }: ProtocolFormProps) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [keygenLoading, setKeygenLoading] = useState<'vless-x25519' | 'vless-pq' | 'ss2022' | null>(null);
  const isXray =
    form.protocol === 'VLESS' ||
    form.protocol === 'VMESS' ||
    form.protocol === 'TROJAN' ||
    form.protocol === 'SHADOWSOCKS';

  const portRangeValidation = parsePortRange(form.hy2PortRange);

  const handleGenVlessEnc = async (variant: 'x25519' | 'mlkem768') => {
    setKeygenLoading(variant === 'x25519' ? 'vless-x25519' : 'vless-pq');
    try {
      const res = await inboundsApi.generateKeys({ kind: 'vlessenc' });
      const pair = res[variant] as { decryption?: string; encryption?: string } | undefined;
      if (pair?.decryption && pair?.encryption) {
        onChange({ vlessDecryption: pair.decryption, vlessEncryption: pair.encryption });
        toast({
          title: isRu
            ? `Ключи VLESS Encryption (${variant.toUpperCase()}) созданы`
            : `Generated ${variant.toUpperCase()} VLESS Encryption`,
          variant: 'success',
        });
      }
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка генерации ключей' : 'Key generation failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setKeygenLoading(null);
    }
  };

  const toggleDestOverride = (token: string) => {
    const next = form.sniffingDestOverride.includes(token)
      ? form.sniffingDestOverride.filter((t) => t !== token)
      : [...form.sniffingDestOverride, token];
    onChange({ sniffingDestOverride: next });
  };

  return (
    <div className="space-y-4">
      {form.protocol === 'VLESS' && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>XTLS Flow</Label>
              <Select
                value={form.vlessFlow}
                onValueChange={(v) => onChange({ vlessFlow: v as VlessFlowType })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">None</SelectItem>
                  <SelectItem value="xtls-rprx-vision">xtls-rprx-vision</SelectItem>
                  <SelectItem value="xtls-rprx-vision-udp443">xtls-rprx-vision-udp443</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>VLESS Route Tag</Label>
              <Input
                placeholder="e.g. 0x0001"
                value={form.vlessRoute}
                onChange={(e) => onChange({ vlessRoute: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label>{isRu ? 'Расшифровка сервера (vlessenc / ML-KEM-768 PQ)' : 'Decryption (vlessenc / ML-KEM-768 PQ)'}</Label>
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    loading={keygenLoading === 'vless-x25519'}
                    onClick={() => handleGenVlessEnc('x25519')}
                  >
                    <Sparkles className="h-3.5 w-3.5" /> {isRu ? 'Ключ X25519 Enc' : 'Gen X25519 Enc'}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    loading={keygenLoading === 'vless-pq'}
                    onClick={() => handleGenVlessEnc('mlkem768')}
                  >
                    <Shield className="h-3.5 w-3.5" /> {isRu ? 'Ключ ML-KEM-768 PQ' : 'Gen ML-KEM-768 PQ'}
                  </Button>
                </div>
              </div>
              <Input
                placeholder="none or mlkem768x25519plus.native..."
                value={form.vlessDecryption}
                onChange={(e) => onChange({ vlessDecryption: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="sm:col-span-2 space-y-1.5">
              <Label>{isRu ? 'Клиентское шифрование (vlessenc)' : 'Client Encryption (vlessenc)'}</Label>
              <Input
                placeholder={isRu ? 'Заполняется автоматически при генерации' : 'Optional client encryption string (auto-filled by generator)'}
                value={form.vlessEncryption}
                onChange={(e) => onChange({ vlessEncryption: e.target.value })}
                className="font-mono text-xs"
              />
              {form.vlessEncryption.trim() && form.vlessEncryption.trim().toLowerCase() !== 'none' && (
                <p className="text-[11px] text-amber-500">
                  {isRu
                    ? 'VLESS Encryption поддерживается в Xray 25+, Mihomo, Happ, Throne; в подписках Sing-box такие узлы автоматически пропускаются.'
                    : 'VLESS Encryption is supported by Xray 25+, Mihomo, Happ, Throne; Sing-box subscriptions automatically skip VLESS-PQ entries.'}
                </p>
              )}
            </div>
          </div>
          <details className="rounded-lg border bg-muted/20 p-2.5 text-xs">
            <summary className="cursor-pointer font-medium text-muted-foreground select-none">
              VLESS Fallbacks (JSON array, optional)
            </summary>
            <div className="mt-2">
              <Textarea
                rows={2}
                placeholder='[{"dest": 8080, "xver": 1}]'
                value={form.vlessFallbacksJson}
                onChange={(e) => onChange({ vlessFallbacksJson: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
          </details>
        </div>
      )}

      {form.protocol === 'VMESS' && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label>VMess Cipher</Label>
            <Select
              value={form.vmessCipher}
              onValueChange={(v) => onChange({ vmessCipher: v as InboundFormState['vmessCipher'] })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">auto</SelectItem>
                <SelectItem value="aes-128-gcm">aes-128-gcm</SelectItem>
                <SelectItem value="chacha20-poly1305">chacha20-poly1305</SelectItem>
                <SelectItem value="none">none</SelectItem>
                <SelectItem value="zero">zero</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>Alter ID <span className="text-xs text-muted-foreground font-normal">(deprecated, keep 0)</span></Label>
            <Input
              type="number"
              min={0}
              value={form.alterId}
              onChange={(e) => onChange({ alterId: e.target.value })}
            />
          </div>
        </div>
      )}

      {form.protocol === 'TROJAN' && (
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label>Fallback Server Password (optional)</Label>
            <Input
              value={form.password}
              onChange={(e) => onChange({ password: e.target.value })}
              placeholder="Per-client credentials are injected automatically"
            />
          </div>
          <div className="space-y-1.5">
            <Label>Trojan Fallbacks (JSON array, optional)</Label>
            <Textarea
              rows={2}
              placeholder='[{"dest": 8080, "xver": 1}]'
              value={form.trojanFallbacksJson}
              onChange={(e) => onChange({ trojanFallbacksJson: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
        </div>
      )}

      {form.protocol === 'SHADOWSOCKS' && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label>Method</Label>
            <Select
              value={form.ssMethod}
              onValueChange={(v) => onChange({ ssMethod: v as InboundFormState['ssMethod'] })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</SelectItem>
                <SelectItem value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</SelectItem>
                <SelectItem value="2022-blake3-chacha20-poly1305">2022-blake3-chacha20-poly1305</SelectItem>
                <SelectItem value="aes-256-gcm">aes-256-gcm</SelectItem>
                <SelectItem value="aes-128-gcm">aes-128-gcm</SelectItem>
                <SelectItem value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>Network</Label>
            <Select
              value={form.ssNetwork}
              onValueChange={(v) => onChange({ ssNetwork: v as InboundFormState['ssNetwork'] })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="tcp,udp">tcp,udp</SelectItem>
                <SelectItem value="tcp">tcp</SelectItem>
                <SelectItem value="udp">udp</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="sm:col-span-2 space-y-1.5">
            <div className="flex items-center justify-between">
              <Label>Server PSK / SS-2022 iPSK (Base64)</Label>
              <Button
                type="button"
                variant="outline"
                size="sm"
                loading={keygenLoading === 'ss2022'}
                onClick={async () => {
                  setKeygenLoading('ss2022');
                  try {
                    const res = await inboundsApi.generateKeys({ kind: 'ss2022', method: form.ssMethod });
                    onChange({ password: String(res.key ?? generateSs2022Key(form.ssMethod)) });
                  } catch {
                    onChange({ password: generateSs2022Key(form.ssMethod) });
                  } finally {
                    setKeygenLoading(null);
                  }
                }}
              >
                <Sparkles className="h-3.5 w-3.5" /> Generate Key
              </Button>
            </div>
            <Input
              value={form.password}
              onChange={(e) => onChange({ password: e.target.value })}
              placeholder="Base64 server PSK"
            />
          </div>
        </div>
      )}

      {form.protocol === 'HYSTERIA2' && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>Upload Limit (Mbps)</Label>
              <Input
                type="number"
                min={0}
                placeholder="e.g. 100"
                value={form.hy2BandwidthUp}
                onChange={(e) => onChange({ hy2BandwidthUp: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Download Limit (Mbps)</Label>
              <Input
                type="number"
                min={0}
                placeholder="e.g. 200"
                value={form.hy2BandwidthDown}
                onChange={(e) => onChange({ hy2BandwidthDown: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Max Clients</Label>
              <Input
                type="number"
                min={0}
                value={form.hy2MaxClient}
                onChange={(e) => onChange({ hy2MaxClient: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Max Streams per Client</Label>
              <Input
                type="number"
                min={0}
                value={form.hy2MaxStream}
                onChange={(e) => onChange({ hy2MaxStream: e.target.value })}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <Label>Port Hopping Range (max 64 ports)</Label>
              {form.hy2PortRange.trim() && (
                <Badge variant={portRangeValidation.valid ? 'success' : 'destructive'}>
                  {portRangeValidation.valid
                    ? `${portRangeValidation.count} / 64 ports`
                    : portRangeValidation.error}
                </Badge>
              )}
            </div>
            <Input
              placeholder="e.g. 20000-20063"
              value={form.hy2PortRange}
              onChange={(e) => onChange({ hy2PortRange: e.target.value })}
            />
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>Masquerade (URL or JSON)</Label>
              <Input
                placeholder="https://example.com"
                value={form.hy2Masquerade}
                onChange={(e) => onChange({ hy2Masquerade: e.target.value })}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Ignore Client Bandwidth</Label>
              <Switch
                checked={form.hy2IgnoreClientBandwidth}
                onCheckedChange={(v) => onChange({ hy2IgnoreClientBandwidth: v })}
              />
            </div>
          </div>
        </div>
      )}

      {form.protocol === 'TUIC' && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>Congestion Control</Label>
              <Select
                value={form.tuicCongestionControl}
                onValueChange={(v) =>
                  onChange({ tuicCongestionControl: v as InboundFormState['tuicCongestionControl'] })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="bbr">bbr</SelectItem>
                  <SelectItem value="cubic">cubic</SelectItem>
                  <SelectItem value="new_reno">new_reno</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>UDP Relay Mode</Label>
              <Select
                value={form.tuicUdpRelayMode}
                onValueChange={(v) =>
                  onChange({ tuicUdpRelayMode: v as 'native' | 'quic' })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="native">native</SelectItem>
                  <SelectItem value="quic">quic</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>Auth Timeout</Label>
              <Input
                placeholder="3s"
                value={form.tuicAuthTimeout}
                onChange={(e) => onChange({ tuicAuthTimeout: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Heartbeat Interval</Label>
              <Input
                placeholder="10s"
                value={form.tuicHeartbeat}
                onChange={(e) => onChange({ tuicHeartbeat: e.target.value })}
              />
            </div>
          </div>
          <div className="flex items-center justify-between rounded-lg border px-3 py-2">
            <Label>Zero-RTT Handshake</Label>
            <Switch
              checked={form.tuicZeroRtt}
              onCheckedChange={(v) => onChange({ tuicZeroRtt: v })}
            />
          </div>
        </div>
      )}

      {form.protocol === 'NAIVEPROXY' && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            {isRu
              ? 'Caddy forward_proxy: выберите HTTP/2 (HTTPS) или HTTP/3 (QUIC), домен и сайт-заглушку. Настройки сертификата TLS / ACME находятся во вкладке «TLS (Caddy)».'
              : 'Caddy forward_proxy: configure HTTP/2 (HTTPS) or HTTP/3 (QUIC), domain, privacy headers, and decoy site. Certificate / ACME settings are in the "TLS (Caddy)" tab.'}
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Транспорт (Протокол)' : 'Protocol'}</Label>
              <Select
                value={form.naiveProto}
                onValueChange={(v) => onChange({ naiveProto: v as 'https' | 'quic' })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="https">HTTPS (HTTP/2)</SelectItem>
                  <SelectItem value="quic">QUIC (HTTP/3)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Домен (сайт Caddy)' : 'Domain (Caddy Site)'}</Label>
              <Input
                placeholder="naive.example.com"
                value={form.naiveDomain}
                onChange={(e) => onChange({ naiveDomain: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Папка сайта-заглушки' : 'Fallback Root'}</Label>
              <Input
                placeholder="/var/www/html"
                value={form.naiveFallbackRoot}
                onChange={(e) => onChange({ naiveFallbackRoot: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'WARP Upstream (опционально)' : 'WARP Upstream (optional)'}</Label>
              <Input
                placeholder="socks5://127.0.0.1:40000"
                value={form.naiveWarpUpstream}
                onChange={(e) => onChange({ naiveWarpUpstream: e.target.value })}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Hide IP</Label>
              <Switch checked={form.naiveHideIp} onCheckedChange={(v) => onChange({ naiveHideIp: v })} />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Hide Via</Label>
              <Switch checked={form.naiveHideVia} onCheckedChange={(v) => onChange({ naiveHideVia: v })} />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2 sm:col-span-2">
              <Label>{isRu ? 'Защита от активного зондирования (Probe Resistance)' : 'Probe Resistance'}</Label>
              <Switch
                checked={form.naiveProbeResistance}
                onCheckedChange={(v) => onChange({ naiveProbeResistance: v })}
              />
            </div>
          </div>
        </div>
      )}

      {form.protocol === 'MIERU' && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            {isRu
              ? 'Mieru (mita) использует собственное встроенное шифрование поверх TCP/UDP — TLS-сертификаты и Xray-транспорт не требуются.'
              : 'Mieru (mita) uses its own built-in transport encryption over TCP/UDP — no TLS certificates or Xray stream settings are needed.'}
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Транспорт' : 'Transport'}</Label>
              <Select
                value={form.mieruTransport}
                onValueChange={(v) => onChange({ mieruTransport: v as InboundFormState['mieruTransport'] })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tcp">TCP</SelectItem>
                  <SelectItem value="udp">UDP</SelectItem>
                  <SelectItem value="both">Both (TCP + UDP)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Уровень логирования' : 'Logging Level'}</Label>
              <Select
                value={form.mieruLoggingLevel}
                onValueChange={(v) =>
                  onChange({ mieruLoggingLevel: v as InboundFormState['mieruLoggingLevel'] })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="FATAL">FATAL</SelectItem>
                  <SelectItem value="ERROR">ERROR</SelectItem>
                  <SelectItem value="WARN">WARN</SelectItem>
                  <SelectItem value="INFO">INFO</SelectItem>
                  <SelectItem value="DEBUG">DEBUG</SelectItem>
                  <SelectItem value="TRACE">TRACE</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Диапазон портов (1025–65535)' : 'Port Range (1025–65535)'}</Label>
              <Input
                placeholder="e.g. 20000-20020"
                value={form.mieruPortRange}
                onChange={(e) => onChange({ mieruPortRange: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Домен / Хост' : 'Domain / Host'}</Label>
              <Input
                placeholder="optional host override"
                value={form.mieruDomain}
                onChange={(e) => onChange({ mieruDomain: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>MTU (1280–1500)</Label>
              <Input
                type="number"
                min={1280}
                max={1500}
                placeholder="1400"
                value={form.mieruMtu}
                onChange={(e) => onChange({ mieruMtu: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Мультиплексирование (Multiplexing)' : 'Multiplexing'}</Label>
              <Select
                value={form.mieruMultiplexing}
                onValueChange={(v) =>
                  onChange({ mieruMultiplexing: v as InboundFormState['mieruMultiplexing'] })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="MULTIPLEXING_OFF">OFF</SelectItem>
                  <SelectItem value="MULTIPLEXING_LOW">LOW</SelectItem>
                  <SelectItem value="MULTIPLEXING_MIDDLE">MIDDLE</SelectItem>
                  <SelectItem value="MULTIPLEXING_HIGH">HIGH</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Рукопожатие (Handshake Mode)' : 'Handshake Mode'}</Label>
              <Select
                value={form.mieruHandshakeMode}
                onValueChange={(v) =>
                  onChange({ mieruHandshakeMode: v as InboundFormState['mieruHandshakeMode'] })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="HANDSHAKE_STANDARD">STANDARD</SelectItem>
                  <SelectItem value="HANDSHAKE_NO_WAIT">NO_WAIT (0-RTT)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </div>
      )}

      {form.protocol === 'TGWEB' && (
        <div className="space-y-2">
          <p className="text-xs text-muted-foreground">
            {isRu
              ? 'Прокси для Telegram Desktop (tg://webproxy). Порт ниже — локальный (например 18080); наружу 443 отдаёт Caddy. Нужны DNS-имя с сертификатом и установка из карточки ноды.'
              : 'Proxy for Telegram Desktop (tg://webproxy). The port above is a private loopback port (e.g. 18080); Caddy serves 443. Needs a DNS name with a certificate.'}
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Домен (DNS-имя)' : 'Domain (DNS name)'}</Label>
              <Input
                placeholder="tg.example.com"
                value={form.tgwebDomain}
                onChange={(e) => onChange({ tgwebDomain: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Публичный адрес ноды (IP:443)' : 'Node public address (IP:443)'}</Label>
              <Input
                placeholder="203.0.113.10:443"
                value={form.tgwebPublicAddr}
                onChange={(e) => onChange({ tgwebPublicAddr: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Путь (необязательно)' : 'Base path (optional)'}</Label>
              <Input
                placeholder="telegram/web"
                value={form.tgwebBasePath}
                onChange={(e) => onChange({ tgwebBasePath: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Carrier</Label>
              <Select
                value={form.tgwebCarrier}
                onValueChange={(v) => onChange({ tgwebCarrier: v as InboundFormState['tgwebCarrier'] })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="https-lanes">https-lanes</SelectItem>
                  <SelectItem value="https">https</SelectItem>
                  <SelectItem value="websocket">websocket</SelectItem>
                  <SelectItem value="websocket-lanes">websocket-lanes</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Режим секрета' : 'Secret mode'}</Label>
              <Select
                value={form.tgwebSecretMode}
                onValueChange={(v) => onChange({ tgwebSecretMode: v as InboundFormState['tgwebSecretMode'] })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="dd">dd</SelectItem>
                  <SelectItem value="plain">plain</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Папка сайта-заглушки' : 'Decoy site folder'}</Label>
              <Input
                value={form.tgwebFallbackRoot}
                onChange={(e) => onChange({ tgwebFallbackRoot: e.target.value })}
              />
            </div>
          </div>
        </div>
      )}

      {form.protocol === 'ANYTLS' && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label>Idle Check Interval</Label>
              <Input
                value={form.anytlsIdleCheckInterval}
                onChange={(e) => onChange({ anytlsIdleCheckInterval: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Idle Timeout</Label>
              <Input
                value={form.anytlsIdleTimeout}
                onChange={(e) => onChange({ anytlsIdleTimeout: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Min Idle Sessions</Label>
              <Input
                type="number"
                min={0}
                value={form.anytlsMinIdleSession}
                onChange={(e) => onChange({ anytlsMinIdleSession: e.target.value })}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label>Padding Scheme (one rule per line)</Label>
            <Textarea
              rows={3}
              placeholder="stop=8&#10;0=30-30&#10;1=100-400"
              value={form.anytlsPaddingScheme}
              onChange={(e) => onChange({ anytlsPaddingScheme: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
        </div>
      )}

      {form.protocol === 'SHADOWTLS' && (
        <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-primary">
            ShadowTLS v3 Handshake & Detour (Sing-box)
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>ShadowTLS Version</Label>
              <Select
                value={form.shadowtlsVersion}
                onValueChange={(v) =>
                  onChange({ shadowtlsVersion: v as InboundFormState['shadowtlsVersion'] })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="3">v3 (Recommended)</SelectItem>
                  <SelectItem value="2">v2</SelectItem>
                  <SelectItem value="1">v1</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>Handshake Server (SNI)</Label>
              <Input
                placeholder="www.microsoft.com"
                value={form.shadowtlsHandshakeServer}
                onChange={(e) =>
                  onChange({ shadowtlsHandshakeServer: e.target.value, shadowtlsSni: e.target.value })
                }
              />
            </div>
            <div className="space-y-1.5">
              <Label>Handshake Port</Label>
              <Input
                type="number"
                min={1}
                max={65535}
                value={form.shadowtlsHandshakePort}
                onChange={(e) => onChange({ shadowtlsHandshakePort: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Detour Target Tag (optional)</Label>
              <Input
                placeholder="e.g. ss-backend"
                value={form.shadowtlsDetour}
                onChange={(e) => onChange({ shadowtlsDetour: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Fallback Password</Label>
              <Input
                placeholder="Per-client password injected automatically"
                value={form.password}
                onChange={(e) => onChange({ password: e.target.value })}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Strict Mode (v3)</Label>
              <Switch
                checked={form.shadowtlsStrictMode}
                onCheckedChange={(v) => onChange({ shadowtlsStrictMode: v })}
              />
            </div>
          </div>
        </div>
      )}

      {isXray && (
        <div className="border-t pt-4 space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>Transport Network</Label>
              <Select
                value={form.network}
                onValueChange={(v) => {
                  const net = v as NetworkType;
                  onChange({
                    network: net,
                    ...(net !== 'tcp' && net !== 'raw' ? { vlessFlow: 'none' } : {}),
                  });
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tcp">TCP</SelectItem>
                  <SelectItem value="raw">RAW</SelectItem>
                  <SelectItem value="ws">WebSocket</SelectItem>
                  <SelectItem value="grpc">gRPC</SelectItem>
                  <SelectItem value="httpupgrade">HTTPUpgrade</SelectItem>
                  <SelectItem value="xhttp">XHTTP (SplitHTTP)</SelectItem>
                  <SelectItem value="kcp">mKCP</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {(form.network === 'tcp' || form.network === 'raw') && (
            <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>Header Camouflage</Label>
                  <Select
                    value={form.tcpHeaderType}
                    onValueChange={(v) => onChange({ tcpHeaderType: v as 'none' | 'http' })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">None (Clean TCP/RAW)</SelectItem>
                      <SelectItem value="http">HTTP Header Disguise</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>Accept PROXY Protocol</Label>
                  <Switch
                    checked={form.tcpAcceptProxy}
                    onCheckedChange={(v) => onChange({ tcpAcceptProxy: v })}
                  />
                </div>
              </div>
              {form.tcpHeaderType === 'http' && (
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label>HTTP Header Host</Label>
                    <Input
                      placeholder="cdn.example.com"
                      value={form.tcpHeaderHost}
                      onChange={(e) => onChange({ tcpHeaderHost: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>HTTP Request Path</Label>
                    <Input
                      placeholder="/"
                      value={form.tcpHeaderPath}
                      onChange={(e) => onChange({ tcpHeaderPath: e.target.value })}
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {form.network === 'ws' && (
            <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>WebSocket Path</Label>
                  <Input value={form.wsPath} onChange={(e) => onChange({ wsPath: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>WebSocket Host</Label>
                  <Input value={form.wsHost} onChange={(e) => onChange({ wsHost: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>Heartbeat Period (s)</Label>
                  <Input
                    type="number"
                    min={0}
                    placeholder="0"
                    value={form.wsHeartbeatPeriod}
                    onChange={(e) => onChange({ wsHeartbeatPeriod: e.target.value })}
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>Accept PROXY Protocol</Label>
                  <Switch
                    checked={form.wsAcceptProxy}
                    onCheckedChange={(v) => onChange({ wsAcceptProxy: v })}
                  />
                </div>
              </div>
            </div>
          )}

          {form.network === 'grpc' && (
            <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>gRPC Service Name</Label>
                  <Input
                    value={form.grpcServiceName}
                    onChange={(e) => onChange({ grpcServiceName: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Authority (optional)</Label>
                  <Input
                    value={form.grpcAuthority}
                    onChange={(e) => onChange({ grpcAuthority: e.target.value })}
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>Multi Mode</Label>
                  <Switch
                    checked={form.grpcMultiMode}
                    onCheckedChange={(v) => onChange({ grpcMultiMode: v })}
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>Permit Without Stream</Label>
                  <Switch
                    checked={form.grpcPermitWithoutStream}
                    onCheckedChange={(v) => onChange({ grpcPermitWithoutStream: v })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Idle Timeout (s)</Label>
                  <Input
                    type="number"
                    min={0}
                    placeholder="60"
                    value={form.grpcIdleTimeout}
                    onChange={(e) => onChange({ grpcIdleTimeout: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Initial Window Size (bytes)</Label>
                  <Input
                    type="number"
                    min={0}
                    placeholder="0"
                    value={form.grpcInitialWindowsSize}
                    onChange={(e) => onChange({ grpcInitialWindowsSize: e.target.value })}
                  />
                </div>
              </div>
            </div>
          )}

          {form.network === 'httpupgrade' && (
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>HTTPUpgrade Path</Label>
                <Input
                  value={form.httpupgradePath}
                  onChange={(e) => onChange({ httpupgradePath: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label>HTTPUpgrade Host</Label>
                <Input
                  value={form.httpupgradeHost}
                  onChange={(e) => onChange({ httpupgradeHost: e.target.value })}
                />
              </div>
              <div className="flex items-center justify-between rounded-lg border px-3 py-2 sm:col-span-2">
                <Label>Accept PROXY Protocol</Label>
                <Switch
                  checked={form.httpupgradeAcceptProxy}
                  onCheckedChange={(v) => onChange({ httpupgradeAcceptProxy: v })}
                />
              </div>
            </div>
          )}

          {form.network === 'xhttp' && (
            <XhttpAdvancedSection form={form} onChange={onChange} isRu={isRu} />
          )}

          {form.network === 'h2' && (
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>H2 Path</Label>
                <Input value={form.h2Path} onChange={(e) => onChange({ h2Path: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <Label>H2 Hosts (comma-separated)</Label>
                <Input value={form.h2Host} onChange={(e) => onChange({ h2Host: e.target.value })} />
              </div>
            </div>
          )}

          {form.network === 'kcp' && (
            <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>Header Type</Label>
                  <Select
                    value={form.kcpHeaderType}
                    onValueChange={(v) =>
                      onChange({ kcpHeaderType: v as InboundFormState['kcpHeaderType'] })
                    }
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">none</SelectItem>
                      <SelectItem value="srtp">srtp</SelectItem>
                      <SelectItem value="utp">utp</SelectItem>
                      <SelectItem value="wechat-video">wechat-video</SelectItem>
                      <SelectItem value="dtls">dtls</SelectItem>
                      <SelectItem value="wireguard">wireguard</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>mKCP Seed</Label>
                  <Input value={form.kcpSeed} onChange={(e) => onChange({ kcpSeed: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>MTU</Label>
                  <Input placeholder="1350" value={form.kcpMtu} onChange={(e) => onChange({ kcpMtu: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>TTI (ms)</Label>
                  <Input placeholder="20" value={form.kcpTti} onChange={(e) => onChange({ kcpTti: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>Uplink Capacity (MB/s)</Label>
                  <Input placeholder="5" value={form.kcpUplinkCapacity} onChange={(e) => onChange({ kcpUplinkCapacity: e.target.value })} />
                </div>
                <div className="space-y-1.5">
                  <Label>Downlink Capacity (MB/s)</Label>
                  <Input placeholder="20" value={form.kcpDownlinkCapacity} onChange={(e) => onChange({ kcpDownlinkCapacity: e.target.value })} />
                </div>
              </div>
              <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                <Label>Enable Congestion Control</Label>
                <Switch
                  checked={form.kcpCongestion}
                  onCheckedChange={(v) => onChange({ kcpCongestion: v })}
                />
              </div>
            </div>
          )}

          {/* Xray 26 Sniffing + Sockopt */}
          <details className="rounded-lg border bg-muted/15 p-3 text-xs">
            <summary className="cursor-pointer font-semibold uppercase tracking-wide text-primary select-none">
              Sniffing &amp; Sockopt (Xray 26)
            </summary>
            <div className="mt-3 space-y-4">
              <div className="space-y-2">
                <Label>sniffing.destOverride</Label>
                <div className="flex flex-wrap gap-3 pt-1">
                  {SNIFFING_DEST_TOKENS.map((tok) => (
                    <label key={tok} className="inline-flex items-center gap-1.5 cursor-pointer">
                      <Checkbox
                        checked={form.sniffingDestOverride.includes(tok)}
                        onCheckedChange={() => toggleDestOverride(tok)}
                      />
                      <span className="font-mono">{tok}</span>
                    </label>
                  ))}
                </div>
                <div className="grid gap-2 pt-2 sm:grid-cols-2">
                  <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                    <Label>routeOnly</Label>
                    <Switch
                      checked={form.sniffingRouteOnly}
                      onCheckedChange={(v) => onChange({ sniffingRouteOnly: v })}
                    />
                  </div>
                  <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                    <Label>metadataOnly</Label>
                    <Switch
                      checked={form.sniffingMetadataOnly}
                      onCheckedChange={(v) => onChange({ sniffingMetadataOnly: v })}
                    />
                  </div>
                </div>
                <div className="space-y-1.5 pt-1">
                  <Label>domainsExcluded (comma-separated)</Label>
                  <Input
                    placeholder="courier.push.apple.com, push.services.mozilla.com"
                    value={form.sniffingDomainsExcluded}
                    onChange={(e) => onChange({ sniffingDomainsExcluded: e.target.value })}
                  />
                </div>
              </div>

              <SockoptSection form={form} onChange={onChange} isRu={isRu} />
            </div>
          </details>
        </div>
      )}
    </div>
  );
}
