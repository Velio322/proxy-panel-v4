import { useState } from 'react';
import { Activity, KeyRound, RefreshCw, Sparkles } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { getProtocolModalConfig } from '@/components/inbounds/protocolModalConfig';
import { getApiErrorMessage, inboundsApi } from '@/lib/api';
import { generateRealityKeypair, generateShortId } from '@/lib/core-utils';
import { useUiStore } from '@/lib/store';
import { toast } from '@/hooks/use-toast';
import type { Hy2BbrProfile, Hy2ObfsType, InboundFormState, SecurityType } from '@/components/inbounds/types';

const FINGERPRINTS = [
  'chrome',
  'firefox',
  'safari',
  'ios',
  'android',
  'edge',
  '360',
  'qq',
  'random',
  'randomized',
  'randomizednoalpn',
] as const;

export function validateFinalMaskJson(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (e) {
    return e instanceof Error ? e.message : 'Invalid JSON';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'finalmask must be a JSON object';
  }
  const obj = parsed as Record<string, unknown>;
  if ('type' in obj) {
    return 'Xray 26+ finalmask requires "tcp" / "udp" arrays, e.g. {"tcp": [{"type": "fragment", "settings": {...}}]}';
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k !== 'tcp' && k !== 'udp') {
      return `Unsupported transport "${k}": expected "tcp" or "udp"`;
    }
    if (!Array.isArray(v)) {
      return `finalmask.${k} must be an array`;
    }
    for (let i = 0; i < v.length; i++) {
      const item = v[i];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        return `finalmask.${k}[${i}] must be an object`;
      }
      const itemObj = item as Record<string, unknown>;
      if (typeof itemObj.type !== 'string' || !itemObj.type.trim()) {
        return `finalmask.${k}[${i}].type must be a non-empty string`;
      }
    }
  }
  return null;
}

function FingerprintSelect({
  value,
  onChange,
}: {
  value: string;
  onChange: (value: string) => void;
}) {
  const current = value || 'chrome';
  // Keep a custom value imported from raw JSON selectable instead of silently dropping it.
  const options = (FINGERPRINTS as readonly string[]).includes(current)
    ? FINGERPRINTS
    : [...FINGERPRINTS, current];
  return (
    <div className="space-y-1.5">
      <Label>uTLS Fingerprint</Label>
      <Select value={current} onValueChange={onChange}>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {options.map((fp) => (
            <SelectItem key={fp} value={fp}>
              {fp}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

interface EchSectionProps {
  form: InboundFormState;
  onChange: (patch: Partial<InboundFormState>) => void;
  busy: boolean;
  onGenerate: () => void;
  isRu: boolean;
}

function EchSection({ form, onChange, busy, onGenerate, isRu }: EchSectionProps) {
  return (
    <div className="space-y-2 rounded-lg border p-3">
      <div className="flex items-center justify-between gap-2">
        <Label>ECH (Encrypted Client Hello)</Label>
        <div className="flex items-center gap-2">
          {form.echEnabled && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              loading={busy}
              onClick={onGenerate}
            >
              <Sparkles className="h-3 w-3" /> {isRu ? 'Сгенерировать' : 'Generate ECH'}
            </Button>
          )}
          <Switch
            checked={form.echEnabled}
            onCheckedChange={(v) => onChange({ echEnabled: v })}
          />
        </div>
      </div>
      {form.echEnabled && (
        <div className="space-y-2 pt-1">
          <Input
            placeholder="echConfig (Base64)"
            value={form.echConfig}
            onChange={(e) => onChange({ echConfig: e.target.value })}
            className="font-mono text-xs"
          />
          <Input
            placeholder="echServerKeys (Base64 / PEM)"
            value={form.tlsEchServerKeys}
            onChange={(e) => onChange({ tlsEchServerKeys: e.target.value })}
            className="font-mono text-xs"
          />
          <Input
            placeholder={isRu ? 'echKeyPath (опционально, путь на ноде)' : 'echKeyPath (/etc/ssl/ech.key, optional)'}
            value={form.echKeyPath}
            onChange={(e) => onChange({ echKeyPath: e.target.value })}
            className="font-mono text-xs"
          />
        </div>
      )}
    </div>
  );
}

interface FinalMaskSectionProps {
  enabled: boolean;
  value: string;
  onChange: (patch: Partial<InboundFormState>) => void;
  isRu: boolean;
}

function FinalMaskSection({ enabled, value, onChange, isRu }: FinalMaskSectionProps) {
  const [builderMode, setBuilderMode] = useState<'none' | 'fragment' | 'sudoku'>('none');
  const [fragPackets, setFragPackets] = useState('tlshello');
  const [fragLengths, setFragLengths] = useState('10-20');
  const [fragDelays, setFragDelays] = useState('10-20');
  const [fragMaxSplit, setFragMaxSplit] = useState('4');
  const [sudokuPassword, setSudokuPassword] = useState('change-me');
  const [sudokuAscii, setSudokuAscii] = useState<'prefer_entropy' | 'prefer_ascii'>('prefer_entropy');
  const [sudokuMin, setSudokuMin] = useState('7');
  const [sudokuMax, setSudokuMax] = useState('17');

  const applyFragment = (
    packets = fragPackets,
    lengths = fragLengths,
    delays = fragDelays,
    maxSplit = fragMaxSplit,
  ) => {
    onChange({
      finalMaskJson: JSON.stringify(
        {
          tcp: [
            {
              type: 'fragment',
              settings: {
                packets: packets.trim() || 'tlshello',
                lengths: [lengths.trim() || '10-20'],
                delays: [delays.trim() || '10-20'],
                maxSplit: maxSplit.trim() || '4',
              },
            },
          ],
        },
        null,
        2,
      ),
    });
  };

  const applySudoku = (
    password = sudokuPassword,
    ascii = sudokuAscii,
    pMin = sudokuMin,
    pMax = sudokuMax,
  ) => {
    onChange({
      finalMaskJson: JSON.stringify(
        {
          tcp: [
            {
              type: 'sudoku',
              settings: {
                password: password.trim() || 'change-me',
                ascii,
                paddingMin: Math.max(0, Number(pMin) || 0),
                paddingMax: Math.max(0, Number(pMax) || 17),
              },
            },
          ],
        },
        null,
        2,
      ),
    });
  };

  const randomizeSecret = (len = 16) => {
    const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
  };

  const randInt = (min: number, max: number) => Math.floor(Math.random() * (max - min + 1)) + min;

  const randomizeAntiDpi = () => {
    if (builderMode === 'sudoku') {
      const nextPass = randomizeSecret(16);
      const nextMin = String(randInt(8, 20));
      const nextMax = String(randInt(32, 72));
      setSudokuPassword(nextPass);
      setSudokuMin(nextMin);
      setSudokuMax(nextMax);
      applySudoku(nextPass, sudokuAscii, nextMin, nextMax);
      return;
    }
    const minLen = randInt(40, 100);
    const maxLen = minLen + randInt(40, 120);
    const minDelay = randInt(5, 18);
    const maxDelay = minDelay + randInt(8, 22);
    const nextLengths = `${minLen}-${maxLen}`;
    const nextDelays = `${minDelay}-${maxDelay}`;
    const nextSplit = String(randInt(8, 16));
    setBuilderMode('fragment');
    setFragPackets('tlshello');
    setFragLengths(nextLengths);
    setFragDelays(nextDelays);
    setFragMaxSplit(nextSplit);
    applyFragment('tlshello', nextLengths, nextDelays, nextSplit);
  };

  const applyUdpRandomMask = () => {
    setBuilderMode('none');
    onChange({
      finalMaskJson: JSON.stringify(
        {
          udp: [
            {
              type: 'salamander',
              settings: { password: randomizeSecret(16) },
            },
            {
              type: 'noise',
              settings: { reset: 0, noise: [{ rand: '10-20', delay: '10-20' }] },
            },
          ],
        },
        null,
        2,
      ),
    });
  };

  const jsonErr = validateFinalMaskJson(value);

  return (
    <div className="space-y-2 rounded-lg border p-3">
      <div className="flex items-center justify-between">
        <Label>FinalMask (Xray v26+)</Label>
        <Switch
          checked={enabled}
          onCheckedChange={(v) => onChange({ finalMaskEnabled: v })}
        />
      </div>
      {enabled && (
        <div className="space-y-2 pt-1">
          <div className="flex flex-wrap gap-1.5">
            <Button
              type="button"
              variant={builderMode === 'fragment' ? 'default' : 'outline'}
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => {
                setBuilderMode('fragment');
                applyFragment();
              }}
            >
              TCP Fragment
            </Button>
            <Button
              type="button"
              variant={builderMode === 'sudoku' ? 'default' : 'outline'}
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => {
                setBuilderMode('sudoku');
                applySudoku();
              }}
            >
              Sudoku
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => {
                setBuilderMode('none');
                onChange({
                  finalMaskJson: JSON.stringify(
                    {
                      tcp: [
                        {
                          type: 'header-custom',
                          settings: { clients: [], servers: [], errors: [] },
                        },
                      ],
                    },
                    null,
                    2,
                  ),
                });
              }}
            >
              Header Custom
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={applyUdpRandomMask}
            >
              UDP Anti-DPI (random)
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={randomizeAntiDpi}
            >
              <Sparkles className="mr-1 h-3 w-3" />
              {isRu ? 'Рандомизировать Anti-DPI' : 'Randomize Anti-DPI'}
            </Button>
          </div>

          {builderMode === 'fragment' && (
            <div className="grid gap-1.5 rounded-md border bg-muted/20 p-2 sm:grid-cols-2 text-xs">
              <div className="space-y-1">
                <Label className="text-[11px]">packets</Label>
                <Input
                  value={fragPackets}
                  onChange={(e) => {
                    setFragPackets(e.target.value);
                    applyFragment(e.target.value, fragLengths, fragDelays, fragMaxSplit);
                  }}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">lengths</Label>
                <Input
                  value={fragLengths}
                  onChange={(e) => {
                    setFragLengths(e.target.value);
                    applyFragment(fragPackets, e.target.value, fragDelays, fragMaxSplit);
                  }}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">delays (ms)</Label>
                <Input
                  value={fragDelays}
                  onChange={(e) => {
                    setFragDelays(e.target.value);
                    applyFragment(fragPackets, fragLengths, e.target.value, fragMaxSplit);
                  }}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">maxSplit</Label>
                <Input
                  value={fragMaxSplit}
                  onChange={(e) => {
                    setFragMaxSplit(e.target.value);
                    applyFragment(fragPackets, fragLengths, fragDelays, e.target.value);
                  }}
                />
              </div>
            </div>
          )}

          {builderMode === 'sudoku' && (
            <div className="grid gap-1.5 rounded-md border bg-muted/20 p-2 sm:grid-cols-2 text-xs">
              <div className="space-y-1">
                <Label className="text-[11px]">{isRu ? 'Пароль' : 'Password'}</Label>
                <Input
                  value={sudokuPassword}
                  onChange={(e) => {
                    setSudokuPassword(e.target.value);
                    applySudoku(e.target.value, sudokuAscii, sudokuMin, sudokuMax);
                  }}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">ASCII mode</Label>
                <Select
                  value={sudokuAscii}
                  onValueChange={(v) => {
                    const mode = v as 'prefer_entropy' | 'prefer_ascii';
                    setSudokuAscii(mode);
                    applySudoku(sudokuPassword, mode, sudokuMin, sudokuMax);
                  }}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="prefer_entropy">prefer_entropy</SelectItem>
                    <SelectItem value="prefer_ascii">prefer_ascii</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">paddingMin</Label>
                <Input
                  type="number"
                  min={0}
                  value={sudokuMin}
                  onChange={(e) => {
                    setSudokuMin(e.target.value);
                    applySudoku(sudokuPassword, sudokuAscii, e.target.value, sudokuMax);
                  }}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">paddingMax</Label>
                <Input
                  type="number"
                  min={0}
                  value={sudokuMax}
                  onChange={(e) => {
                    setSudokuMax(e.target.value);
                    applySudoku(sudokuPassword, sudokuAscii, sudokuMin, e.target.value);
                  }}
                />
              </div>
            </div>
          )}

          <Textarea
            rows={4}
            placeholder='{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["10-20"], "delays": ["10-20"]}}]}'
            value={value}
            onChange={(e) => onChange({ finalMaskJson: e.target.value })}
            className="font-mono text-xs"
          />
          {jsonErr && <p className="text-[11px] text-destructive">{jsonErr}</p>}
        </div>
      )}
    </div>
  );
}

interface TabSecurityProps {
  form: InboundFormState;
  onChange: (patch: Partial<InboundFormState>) => void;
}

export function TabSecurity({ form, onChange }: TabSecurityProps) {
  const isRu = useUiStore((s) => s.language) === 'ru';
  const [genBusy, setGenBusy] = useState<'reality' | 'mldsa65' | 'ech' | 'sni' | null>(null);
  const [sniProbe, setSniProbe] = useState<Awaited<ReturnType<typeof inboundsApi.probeSni>> | null>(null);
  const { securityMode } = getProtocolModalConfig(form.protocol, isRu, form.portShares.length);

  if (securityMode === 'none') {
    return null;
  }

  const handleProbeSni = async () => {
    const target = form.realityDest.trim() || 'www.google.com:443';
    const firstSni = form.realityServerNames
      .split(',')
      .map((s) => s.trim())
      .find(Boolean);
    setGenBusy('sni');
    try {
      const res = await inboundsApi.probeSni({ target, sni: firstSni });
      setSniProbe(res);
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка проверки SNI' : 'SNI probe failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setGenBusy(null);
    }
  };

  const handleGenEch = async () => {
    setGenBusy('ech');
    try {
      const sniTarget = form.sni.trim() || undefined;
      const res = await inboundsApi.generateKeys({ kind: 'ech', serverName: sniTarget });
      onChange({
        echConfig: String(res.echConfig ?? ''),
        tlsEchServerKeys: String(res.echServerKeys ?? ''),
      });
      toast({
        title: isRu ? 'ECH-ключи сгенерированы' : 'ECH keypair generated',
        variant: 'success',
      });
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка генерации ECH' : 'ECH generation failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setGenBusy(null);
    }
  };

  const handleGenReality = async () => {
    setGenBusy('reality');
    try {
      const res = await inboundsApi.generateKeys({ kind: 'reality' });
      onChange({
        realityPrivateKey: String(res.privateKey ?? ''),
        realityPublicKey: String(res.publicKey ?? ''),
        ...(typeof res.shortId === 'string' && !form.realityShortIds.trim()
          ? { realityShortIds: res.shortId }
          : {}),
      });
    } catch {
      const pair = generateRealityKeypair();
      onChange({
        realityPrivateKey: pair.privateKey,
        realityPublicKey: pair.publicKey,
      });
    } finally {
      setGenBusy(null);
    }
  };

  const handleGenMldsa65 = async () => {
    setGenBusy('mldsa65');
    try {
      const res = await inboundsApi.generateKeys({ kind: 'mldsa65' });
      onChange({
        mldsa65Seed: String(res.seed ?? ''),
        mldsa65Verify: String(res.verify ?? ''),
      });
      toast({
        title: isRu ? 'Ключи ML-DSA-65 PQ сгенерированы' : 'ML-DSA-65 post-quantum keys generated',
        variant: 'success',
      });
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка генерации ML-DSA-65' : 'ML-DSA-65 generation failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setGenBusy(null);
    }
  };

  if (securityMode === 'naive-tls') {
    return (
      <div className="space-y-3 rounded-lg border p-3">
        <div className="text-xs font-semibold uppercase tracking-wide text-primary">
          {isRu ? 'Сертификат Caddy (HTTPS / QUIC)' : 'Caddy TLS Certificate'}
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1.5 sm:col-span-2">
            <Label>{isRu ? 'Режим TLS' : 'TLS Mode'}</Label>
            <Select
              value={form.naiveTlsMode}
              onValueChange={(v) => onChange({ naiveTlsMode: v as 'letsencrypt' | 'custom' })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="custom">
                  {isRu ? 'Свой сертификат / ключ на ноде' : 'Custom Cert/Key'}
                </SelectItem>
                <SelectItem value="letsencrypt">Let&apos;s Encrypt (ACME)</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {form.naiveTlsMode === 'custom' ? (
            <>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Путь к сертификату' : 'Certificate Path'}</Label>
                <Input
                  placeholder="/etc/mypanel3-node/tls/fullchain.pem"
                  value={form.certFile}
                  onChange={(e) => onChange({ certFile: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Путь к приватному ключу' : 'Private Key Path'}</Label>
                <Input
                  placeholder="/etc/mypanel3-node/tls/privkey.pem"
                  value={form.keyFile}
                  onChange={(e) => onChange({ keyFile: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>
            </>
          ) : (
            <div className="space-y-2 sm:col-span-2">
              <div className="space-y-1.5">
                <Label>ACME Email</Label>
                <Input
                  placeholder="admin@example.com"
                  value={form.naiveEmail}
                  onChange={(e) => onChange({ naiveEmail: e.target.value })}
                />
              </div>
              <p className="text-xs text-muted-foreground">
                {isRu
                  ? `Caddy автоматически получит и будет продлевать сертификат для домена ${form.naiveDomain.trim() || 'domain'} (нужен открытый порт 80/443 или DNS).`
                  : `Caddy will automatically obtain and renew a TLS certificate for ${form.naiveDomain.trim() || 'domain'}.`}
              </p>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (securityMode === 'singbox-tls') {
    const alpnPlaceholder = form.protocol === 'TUIC' ? 'h3' : 'h2,http/1.1';
    return (
      <div className="space-y-3 rounded-lg border p-3">
        <div className="text-xs font-semibold uppercase tracking-wide text-primary">
          {form.protocol} TLS (Sing-box)
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label>SNI (Server Name)</Label>
            <Input
              placeholder="example.com"
              value={form.sni}
              onChange={(e) => onChange({ sni: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>ALPN (comma-separated)</Label>
            <Input
              placeholder={alpnPlaceholder}
              value={form.alpn}
              onChange={(e) => onChange({ alpn: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label>{isRu ? 'Путь к сертификату' : 'Certificate Path'}</Label>
            <Input
              placeholder="/etc/ssl/cert.pem"
              value={form.certFile}
              onChange={(e) => onChange({ certFile: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label>{isRu ? 'Путь к приватному ключу' : 'Private Key Path'}</Label>
            <Input
              placeholder="/etc/ssl/key.pem"
              value={form.keyFile}
              onChange={(e) => onChange({ keyFile: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex items-center justify-between rounded-lg border px-3 py-2 sm:col-span-2">
            <Label>Allow Insecure</Label>
            <Switch
              checked={form.allowInsecure}
              onCheckedChange={(v) => onChange({ allowInsecure: v })}
            />
          </div>
        </div>
      </div>
    );
  }

  if (securityMode === 'hysteria2') {
    return (
      <div className="space-y-4">
        <div className="space-y-3 rounded-lg border p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-primary">
            Hysteria2 TLS (QUIC)
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>SNI (Server Name)</Label>
              <Input
                placeholder="example.com"
                value={form.sni}
                onChange={(e) => onChange({ sni: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>ALPN (comma-separated)</Label>
              <Input
                placeholder="h3"
                value={form.alpn}
                onChange={(e) => onChange({ alpn: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Путь к сертификату' : 'Certificate Path'}</Label>
              <Input
                placeholder="/etc/ssl/cert.pem"
                value={form.certFile}
                onChange={(e) => onChange({ certFile: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Путь к приватному ключу' : 'Private Key Path'}</Label>
              <Input
                placeholder="/etc/ssl/key.pem"
                value={form.keyFile}
                onChange={(e) => onChange({ keyFile: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2 sm:col-span-2">
              <Label>Allow Insecure</Label>
              <Switch
                checked={form.allowInsecure}
                onCheckedChange={(v) => onChange({ allowInsecure: v })}
              />
            </div>
          </div>
        </div>

        {/* Hysteria2 Obfuscation, BBR & Chrome Parrot */}
        <div className="space-y-3 rounded-lg border p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-primary">
            {isRu ? 'Обфускация и профиль QUIC' : 'Obfuscation & QUIC Profile'}
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Обфускация' : 'Obfuscation'}</Label>
              <Select
                value={form.hy2ObfsType}
                onValueChange={(v) => onChange({ hy2ObfsType: v as Hy2ObfsType })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">None</SelectItem>
                  <SelectItem value="salamander">Salamander</SelectItem>
                  <SelectItem value="gecko">Gecko</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {form.hy2ObfsType !== 'none' && (
              <div className="space-y-1.5">
                <Label>Obfs Password</Label>
                <Input
                  value={form.hy2ObfsPassword}
                  onChange={(e) => onChange({ hy2ObfsPassword: e.target.value })}
                />
              </div>
            )}
            {form.hy2ObfsType === 'gecko' && (
              <>
                <div className="space-y-1.5">
                  <Label>Gecko Min Packet Size</Label>
                  <Input
                    type="number"
                    min={0}
                    value={form.hy2GeckoMinPacketSize}
                    onChange={(e) => onChange({ hy2GeckoMinPacketSize: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Gecko Max Packet Size</Label>
                  <Input
                    type="number"
                    min={0}
                    value={form.hy2GeckoMaxPacketSize}
                    onChange={(e) => onChange({ hy2GeckoMaxPacketSize: e.target.value })}
                  />
                </div>
              </>
            )}
            <div className="space-y-1.5">
              <Label>BBR Profile</Label>
              <Select
                value={form.hy2BbrProfile}
                onValueChange={(v) => onChange({ hy2BbrProfile: v as Hy2BbrProfile })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">Default</SelectItem>
                  <SelectItem value="conservative">Conservative</SelectItem>
                  <SelectItem value="standard">Standard</SelectItem>
                  <SelectItem value="aggressive">Aggressive</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Disable Chrome Parrot</Label>
              <Switch
                checked={form.disableChromeParrot}
                onCheckedChange={(v) => onChange({ disableChromeParrot: v })}
              />
            </div>
          </div>
        </div>

        {/* ECH for Hysteria2 */}
        <EchSection
          form={form}
          onChange={onChange}
          busy={genBusy === 'ech'}
          onGenerate={handleGenEch}
          isRu={isRu}
        />
      </div>
    );
  }

  // securityMode === 'xray'
  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label>{isRu ? 'Шифрование потока (Security)' : 'Stream Security'}</Label>
        <Select
          value={form.security}
          onValueChange={(v) => onChange({ security: v as SecurityType })}
        >
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">{isRu ? 'Без TLS (None)' : 'None'}</SelectItem>
            <SelectItem value="tls">TLS</SelectItem>
            <SelectItem value="reality">Reality</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {form.security === 'tls' && (
        <div className="space-y-3 rounded-lg border p-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>SNI (Server Name)</Label>
              <Input
                placeholder="example.com"
                value={form.sni}
                onChange={(e) => onChange({ sni: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>ALPN (comma-separated)</Label>
              <Input
                placeholder="h2,http/1.1"
                value={form.alpn}
                onChange={(e) => onChange({ alpn: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Certificate Path</Label>
              <Input
                placeholder="/etc/ssl/cert.pem"
                value={form.certFile}
                onChange={(e) => onChange({ certFile: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Private Key Path</Label>
              <Input
                placeholder="/etc/ssl/key.pem"
                value={form.keyFile}
                onChange={(e) => onChange({ keyFile: e.target.value })}
              />
            </div>
            <FingerprintSelect value={form.fingerprint} onChange={(v) => onChange({ fingerprint: v })} />
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Allow Insecure</Label>
              <Switch
                checked={form.allowInsecure}
                onCheckedChange={(v) => onChange({ allowInsecure: v })}
              />
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2 border-t pt-3">
            <div className="space-y-1.5">
              <Label>Pinned Peer Cert SHA-256</Label>
              <Input
                placeholder="SHA-256 hex/base64 pin(s)"
                value={form.pinnedPeerCertSha256}
                onChange={(e) => onChange({ pinnedPeerCertSha256: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Verify Peer Cert By Name</Label>
              <Input
                placeholder="host1.example.com"
                value={form.verifyPeerCertByName}
                onChange={(e) => onChange({ verifyPeerCertByName: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Cipher Suites (optional)</Label>
              <Input
                placeholder="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
                value={form.tlsCipherSuites}
                onChange={(e) => onChange({ tlsCipherSuites: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label>Curve Preferences</Label>
              <Input
                placeholder="X25519,P-256"
                value={form.tlsCurvePreferences}
                onChange={(e) => onChange({ tlsCurvePreferences: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>OCSP Stapling Interval (s)</Label>
              <Input
                type="number"
                min={0}
                placeholder="3600"
                value={form.tlsOcspStapling}
                onChange={(e) => onChange({ tlsOcspStapling: e.target.value })}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>Reject Unknown SNI</Label>
              <Switch
                checked={form.tlsRejectUnknownSni}
                onCheckedChange={(v) => onChange({ tlsRejectUnknownSni: v })}
              />
            </div>
          </div>
        </div>
      )}

      {form.security === 'reality' && (
        <div className="space-y-3 rounded-lg border p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide text-primary">
              {isRu ? 'Настройки Reality (X25519 / PQ)' : 'Reality Configuration (X25519 / PQ)'}
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                loading={genBusy === 'sni'}
                onClick={handleProbeSni}
              >
                <Activity className="h-3.5 w-3.5" /> {isRu ? 'Проверить SNI' : 'Probe SNI'}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                loading={genBusy === 'mldsa65'}
                onClick={handleGenMldsa65}
              >
                <Sparkles className="h-3.5 w-3.5" /> {isRu ? 'Ключи ML-DSA-65' : 'Generate ML-DSA-65 PQ'}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                loading={genBusy === 'reality'}
                onClick={handleGenReality}
              >
                <KeyRound className="h-3.5 w-3.5" /> {isRu ? 'Ключи X25519' : 'Generate X25519 Keypair'}
              </Button>
            </div>
          </div>

          {sniProbe && (
            <div className="space-y-1.5 rounded-md border bg-muted/30 p-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={sniProbe.suitable ? 'default' : 'destructive'}>
                    {sniProbe.suitable
                      ? isRu
                        ? 'Подходит для Reality'
                        : 'Suitable for Reality'
                      : isRu
                        ? 'Есть проблемы'
                        : 'Issues Detected'}
                  </Badge>
                  <span className="font-mono text-[11px]">
                    {sniProbe.target} (SNI: {sniProbe.sni})
                  </span>
                </div>
                <span className="text-muted-foreground">
                  {sniProbe.latencyMs} ms{sniProbe.resolvedIp ? ` · ${sniProbe.resolvedIp}` : ''}
                </span>
              </div>
              <div className="flex flex-wrap gap-2 text-[11px] text-muted-foreground">
                <span>TLS 1.3: {sniProbe.tls13 ? 'OK' : sniProbe.tlsVersion || 'NO'}</span>
                <span>ALPN: {sniProbe.alpn || 'none'}</span>
                <span>Cert: {sniProbe.certValidTime ? 'valid' : 'expired'}</span>
                <span>SAN/CN: {sniProbe.sniMatchesCert ? 'match' : 'mismatch'}</span>
                {sniProbe.certIssuer && <span className="truncate max-w-xs">Issuer: {sniProbe.certIssuer}</span>}
              </div>
              {sniProbe.issues.length > 0 && (
                <ul className="list-disc pl-4 text-[11px] text-destructive">
                  {sniProbe.issues.map((issue) => (
                    <li key={issue}>{issue}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="grid gap-2 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{isRu ? 'Цель маскировки (Target / Dest)' : 'Target / Dest'}</Label>
              <Input
                placeholder="www.google.com:443"
                value={form.realityDest}
                onChange={(e) => onChange({ realityDest: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Домены SNI (через запятую)' : 'Server Names (comma-separated)'}</Label>
              <Input
                placeholder="www.google.com"
                value={form.realityServerNames}
                onChange={(e) => onChange({ realityServerNames: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Приватный ключ (Private Key)' : 'Private Key (X25519 Base64url)'}</Label>
              <Input
                value={form.realityPrivateKey}
                onChange={(e) => onChange({ realityPrivateKey: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Публичный ключ (Public Key)' : 'Public Key (X25519 Base64url)'}</Label>
              <Input
                value={form.realityPublicKey}
                onChange={(e) => onChange({ realityPublicKey: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label>{isRu ? 'Short IDs (hex через запятую)' : 'Short IDs (comma-separated hex)'}</Label>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-6 px-2 text-xs"
                  onClick={() => onChange({ realityShortIds: generateShortId(8) })}
                >
                  <RefreshCw className="h-3 w-3" /> {isRu ? 'Новый' : 'New'}
                </Button>
              </div>
              <Input
                value={form.realityShortIds}
                onChange={(e) => onChange({ realityShortIds: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <FingerprintSelect value={form.fingerprint} onChange={(v) => onChange({ fingerprint: v })} />
            <div className="space-y-1.5">
              <Label>SpiderX</Label>
              <Input
                value={form.realitySpiderX}
                onChange={(e) => onChange({ realitySpiderX: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>ML-DSA-65 Seed (PQ)</Label>
              <Input
                placeholder="Optional mldsa65Seed"
                value={form.mldsa65Seed}
                onChange={(e) => onChange({ mldsa65Seed: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label>ML-DSA-65 Verify (PQ)</Label>
              <Input
                placeholder="Optional mldsa65Verify"
                value={form.mldsa65Verify}
                onChange={(e) => onChange({ mldsa65Verify: e.target.value })}
                className="font-mono text-xs"
              />
            </div>
          </div>

          <details className="rounded-md border bg-muted/20 p-2.5 text-xs">
            <summary className="cursor-pointer font-medium text-muted-foreground select-none">
              Advanced Reality v26 (xver, Time Diff, Client Ver, Limit Fallback)
            </summary>
            <div className="mt-3 grid gap-2 sm:grid-cols-3">
              <div className="space-y-1.5">
                <Label>PROXY Protocol xver</Label>
                <Input
                  type="number"
                  min={0}
                  max={2}
                  value={form.realityXver}
                  onChange={(e) => onChange({ realityXver: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label>Max Time Diff (ms)</Label>
                <Input
                  type="number"
                  min={0}
                  placeholder="0"
                  value={form.realityMaxTimeDiff}
                  onChange={(e) => onChange({ realityMaxTimeDiff: e.target.value })}
                />
              </div>
              <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                <Label>Debug show</Label>
                <Switch
                  checked={form.realityShow}
                  onCheckedChange={(v) => onChange({ realityShow: v })}
                />
              </div>
              <div className="space-y-1.5">
                <Label>Min Client Ver</Label>
                <Input
                  placeholder="e.g. 25.1.1"
                  value={form.realityMinClientVer}
                  onChange={(e) => onChange({ realityMinClientVer: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label>Max Client Ver</Label>
                <Input
                  placeholder="optional"
                  value={form.realityMaxClientVer}
                  onChange={(e) => onChange({ realityMaxClientVer: e.target.value })}
                />
              </div>
              <div className="sm:col-span-3 grid gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>limitFallbackUpload (JSON)</Label>
                  <Textarea
                    rows={2}
                    placeholder='{"afterBytes": 0, "bytesPerSec": 0}'
                    value={form.realityLimitFallbackUploadJson}
                    onChange={(e) => onChange({ realityLimitFallbackUploadJson: e.target.value })}
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>limitFallbackDownload (JSON)</Label>
                  <Textarea
                    rows={2}
                    placeholder='{"afterBytes": 0, "bytesPerSec": 0}'
                    value={form.realityLimitFallbackDownloadJson}
                    onChange={(e) => onChange({ realityLimitFallbackDownloadJson: e.target.value })}
                    className="font-mono text-xs"
                  />
                </div>
              </div>
            </div>
          </details>
        </div>
      )}

      {/* ECH & FinalMask (Xray v26+) */}
      <div className="grid gap-2 sm:grid-cols-2">
        <EchSection
          form={form}
          onChange={onChange}
          busy={genBusy === 'ech'}
          onGenerate={handleGenEch}
          isRu={isRu}
        />

        <FinalMaskSection
          enabled={form.finalMaskEnabled}
          value={form.finalMaskJson}
          onChange={onChange}
          isRu={isRu}
        />
      </div>
    </div>
  );
}
