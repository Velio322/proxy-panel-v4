import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ArrowRight,
  Clock,
  Cpu,
  Download,
  Edit,
  Layers,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  Server,
  Signal,
  Sparkles,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  PageHero,
  RackEmptyState,
  StatusFilterPills,
  ViewModeToggle,
} from '@/components/ui/PagePrimitives';
import { NodeBladeCard } from '@/components/nodes/NodeBladeCard';
import { NodeLogViewer } from '@/components/nodes/NodeLogViewer';
import { NodeInstallModal, type NodeInstallInitialData } from '@/components/nodes/NodeInstallModal';
import { MeterBar, formatUptime, latencyBadgeClass } from '@/components/nodes/NodeTelemetryPrimitives';
import { getApiErrorMessage, nodesApi } from '@/lib/api';
import { PROTOCOL_COLORS, cn, formatBytes, generateNodeSecret } from '@/lib/core-utils';
import { useTranslation } from '@/lib/i18n';
import { useUiStore } from '@/lib/store';
import { toast } from '@/hooks/use-toast';
import type { NodeItem, NodeStatus, Protocol } from '@/types';

function statusBadgeVariant(status: NodeStatus) {
  switch (status) {
    case 'ONLINE':
      return 'success' as const;
    case 'MAINTENANCE':
      return 'warning' as const;
    default:
      return 'destructive' as const;
  }
}

export function NodesPage() {
  const { t } = useTranslation();
  const language = useUiStore((s) => s.language);
  const isRu = language === 'ru';
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [viewMode, setViewMode] = useState<'blades' | 'table'>(() =>
    searchParams.get('view') === 'table' ? 'table' : 'blades',
  );
  const [search, setSearch] = useState<string>(() => searchParams.get('q') || '');
  const [statusFilter, setStatusFilter] = useState<string>(
    () => searchParams.get('status') || 'all',
  );
  const [checkingAll, setCheckingAll] = useState(false);
  const [upgradingAll, setUpgradingAll] = useState(false);
  const [joinCmd, setJoinCmd] = useState<{ command: string; ttlMinutes: number } | null>(null);
  const [joinBusy, setJoinBusy] = useState(false);
  const [busyAction, setBusyAction] = useState<{ id: string; action: string } | null>(null);
  const [logsNode, setLogsNode] = useState<NodeItem | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<NodeItem | null>(null);
  const [installModal, setInstallModal] = useState<{
    open: boolean;
    nodeId?: string | null;
    initialData?: NodeInstallInitialData | null;
    defaultTab?: 'connect' | 'scenarios';
  }>({ open: false });

  const [name, setName] = useState('');
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [apiPort, setApiPort] = useState('2222');
  const [secret, setSecret] = useState('');
  const [country, setCountry] = useState('');
  const [city, setCity] = useState('');
  const [isp, setIsp] = useState('');
  const [tags, setTags] = useState('');
  const [active, setActive] = useState(true);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setHost('');
    setPort('443');
    setApiPort('2222');
    setSecret(generateNodeSecret(24));
    setCountry('');
    setCity('');
    setIsp('');
    setTags('');
    setActive(true);
    setModalOpen(true);
  };

  useEffect(() => {
    if (searchParams.get('create') === '1') {
      openCreate();
    }
    const next = new URLSearchParams(searchParams);
    next.delete('create');
    if (viewMode === 'table') next.set('view', 'table');
    else next.delete('view');
    if (search.trim()) next.set('q', search);
    else next.delete('q');
    if (statusFilter !== 'all') next.set('status', statusFilter);
    else next.delete('status');
    if (next.toString() !== searchParams.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams, viewMode, search, statusFilter]);

  const { data: nodes = [], isLoading } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
    refetchInterval: 15_000,
  });

  const fleetStats = useMemo(() => {
    let online = 0;
    let offline = 0;
    let maintenance = 0;
    let error = 0;
    let totalInbounds = 0;
    let totalUp = 0;
    let totalDown = 0;
    const cpuVals: number[] = [];
    const memVals: number[] = [];
    const pings: number[] = [];
    const protocols = new Set<Protocol>();

    for (const n of nodes) {
      if (n.status === 'ONLINE') online += 1;
      else if (n.status === 'MAINTENANCE') maintenance += 1;
      else if (n.status === 'ERROR') error += 1;
      else offline += 1;

      totalInbounds += n._count?.inbounds ?? n.inbounds?.length ?? 0;
      totalUp += n.netUpload ?? 0;
      totalDown += n.netDownload ?? 0;

      if (n.status === 'ONLINE') {
        if (n.cpuUsage != null && Number.isFinite(n.cpuUsage)) cpuVals.push(n.cpuUsage);
        if (n.memUsage != null && Number.isFinite(n.memUsage)) memVals.push(n.memUsage);
        if (n.lastPingMs != null && Number.isFinite(n.lastPingMs)) pings.push(n.lastPingMs);
      }

      for (const ib of n.inbounds ?? []) {
        protocols.add(ib.protocol);
      }
    }

    const avgCpu = cpuVals.length > 0 ? cpuVals.reduce((a, b) => a + b, 0) / cpuVals.length : null;
    const avgMem = memVals.length > 0 ? memVals.reduce((a, b) => a + b, 0) / memVals.length : null;
    const avgPing = pings.length > 0 ? pings.reduce((a, b) => a + b, 0) / pings.length : null;
    const totalTraffic = totalUp + totalDown;
    const dlShare = totalTraffic > 0 ? Math.round((totalDown / totalTraffic) * 100) : 50;

    return {
      total: nodes.length,
      online,
      offline,
      maintenance,
      error,
      totalInbounds,
      totalUp,
      totalDown,
      totalTraffic,
      dlShare,
      avgCpu,
      avgMem,
      avgPing,
      outdated: nodes.filter((n) => n.agentUpdateAvailable).length,
      protocols: Array.from(protocols),
    };
  }, [nodes]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return nodes.filter((n) => {
      if (statusFilter === 'outdated') {
        if (!n.agentUpdateAvailable) return false;
      } else if (statusFilter !== 'all' && n.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        n.name,
        n.host,
        n.country ?? '',
        n.city ?? '',
        n.isp ?? '',
        ...(n.tags ?? []),
        ...(n.inbounds ?? []).flatMap((ib) => [ib.protocol, ib.tag, String(ib.port)]),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [nodes, search, statusFilter]);

  const openEdit = (n: NodeItem) => {
    setEditing(n);
    setName(n.name);
    setHost(n.host);
    setPort(String(n.port));
    setApiPort(String(n.apiPort));
    setSecret('');
    setCountry(n.country ?? '');
    setCity(n.city ?? '');
    setIsp(n.isp ?? '');
    setTags((n.tags ?? []).join(', '));
    setActive(n.active);
    setModalOpen(true);
  };

  const saveMut = useMutation({
    mutationFn: async () => {
      const cleanSecret = secret.trim();
      if (!editing && cleanSecret.length < 16) {
        throw new Error(
          isRu ? 'Секрет ноды — минимум 16 символов' : 'Node secret must be at least 16 characters',
        );
      }
      if (editing && cleanSecret && cleanSecret.length < 16) {
        throw new Error(
          isRu ? 'Секрет ноды — минимум 16 символов' : 'Node secret must be at least 16 characters',
        );
      }
      const payload: Record<string, unknown> = {
        name: name.trim(),
        host: host.trim(),
        port: Number(port) || 443,
        apiPort: Number(apiPort) || 2222,
        country: country.trim() || null,
        city: city.trim() || null,
        isp: isp.trim() || null,
        tags: tags
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        active,
        ...(cleanSecret ? { secret: cleanSecret } : {}),
      };
      if (editing) return nodesApi.update(editing.id, payload);
      return nodesApi.create(payload);
    },
    onSuccess: async (saved) => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      setModalOpen(false);
      toast({
        title: editing
          ? isRu
            ? 'Нода обновлена'
            : 'Node updated'
          : isRu
            ? 'Нода добавлена'
            : 'Node created',
        variant: 'success',
      });
      if (!editing && saved?.id) {
        const created = saved as NodeItem & NodeInstallInitialData;
        setInstallModal({
          open: true,
          nodeId: created.id,
          initialData: {
            nodeId: created.id,
            name: created.name,
            host: created.host,
            port: created.port,
            apiPort: created.apiPort,
            secret: created.secret,
            isDomain: created.isDomain,
            panelUrl: created.panelUrl,
            wsUrl: created.wsUrl,
            scriptUrl: created.scriptUrl,
            binaryUrl: created.binaryUrl,
            command: created.command,
            installCommand: created.installCommand,
            setupInstructions: created.setupInstructions,
          },
          defaultTab: 'connect',
        });
      }
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка сохранения' : 'Save failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const actionMut = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'check' | 'push' | 'restart' | 'delete' }) => {
      if (action === 'check') return nodesApi.check(id);
      if (action === 'push') return nodesApi.pushConfig(id);
      if (action === 'restart') return nodesApi.restart(id);
      return nodesApi.delete(id);
    },
    onMutate: (vars) => setBusyAction({ id: vars.id, action: vars.action }),
    onSuccess: (res, vars) => {
      qc.invalidateQueries({ queryKey: ['nodes'] });
      const ok =
        vars.action === 'delete'
          ? true
          : vars.action === 'check'
            ? (res as Record<string, unknown> | undefined)?.status === 'ONLINE'
            : (res as Record<string, unknown> | undefined)?.success === true;
      if (!ok) {
        const rec = (res ?? {}) as Record<string, unknown>;
        toast({
          title: isRu ? 'Операция не выполнена' : 'Action failed',
          description: String(
            rec.error ?? rec.status ?? (isRu ? 'Нода не подтвердила выполнение' : 'Node did not confirm action'),
          ),
          variant: 'destructive',
        });
        return;
      }
      const labels: Record<string, string> = isRu
        ? {
            check: 'Проверка ноды завершена',
            push: 'Конфигурация применена',
            restart: 'Ядра перезапущены',
            delete: 'Нода удалена',
          }
        : {
            check: 'Node health check completed',
            push: 'Configuration synced',
            restart: 'Cores restarted',
            delete: 'Node deleted',
          };
      toast({
        title: labels[vars.action] ?? `Node ${vars.action} succeeded`,
        variant: 'success',
      });
    },
    onError: (err) =>
      toast({
        title: isRu ? 'Ошибка операции' : 'Action failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
    onSettled: () => setBusyAction(null),
  });

  const handleCheckAll = async () => {
    const activeNodes = filtered.filter((n) => n.active);
    if (activeNodes.length === 0) return;
    setCheckingAll(true);
    try {
      const results = await Promise.allSettled(activeNodes.map((n) => nodesApi.check(n.id)));
      const okCount = results.filter((r) => r.status === 'fulfilled' && r.value?.status === 'ONLINE').length;
      qc.invalidateQueries({ queryKey: ['nodes'] });
      toast({
        title: isRu
          ? `Проверено нод: ${okCount} из ${activeNodes.length}`
          : `Checked ${okCount} of ${activeNodes.length} nodes`,
        variant: okCount > 0 ? 'success' : 'destructive',
      });
    } finally {
      setCheckingAll(false);
    }
  };

  const handleUpgradeAllAgents = async () => {
    setUpgradingAll(true);
    try {
      const res = await nodesApi.upgradeAllAgents();
      qc.invalidateQueries({ queryKey: ['nodes'] });
      toast({
        title: isRu
          ? `Обновлено агентов: ${res.upgraded}, пропущено: ${res.skipped}, ошибок: ${res.failed}`
          : `Agents upgraded: ${res.upgraded}, skipped: ${res.skipped}, failed: ${res.failed}`,
        variant: res.failed > 0 ? 'destructive' : 'success',
      });
    } catch (err) {
      toast({
        title: isRu ? 'Ошибка массового обновления агентов' : 'Bulk agent upgrade failed',
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setUpgradingAll(false);
    }
  };

  const openInstallCmd = (node: NodeItem) => {
    setInstallModal({
      open: true,
      nodeId: node.id,
      initialData: {
        nodeId: node.id,
        name: node.name,
        host: node.host,
        port: node.port,
        apiPort: node.apiPort,
      },
      defaultTab: 'connect',
    });
  };

  const statusTabs: Array<{ key: string; label: string; count: number }> = [
    { key: 'all', label: isRu ? 'Все' : 'All', count: fleetStats.total },
    { key: 'ONLINE', label: isRu ? 'Онлайн' : 'Online', count: fleetStats.online },
    { key: 'OFFLINE', label: isRu ? 'Офлайн' : 'Offline', count: fleetStats.offline },
    { key: 'MAINTENANCE', label: isRu ? 'Обслуживание' : 'Maintenance', count: fleetStats.maintenance },
    { key: 'ERROR', label: isRu ? 'Ошибки' : 'Error', count: fleetStats.error },
    ...(fleetStats.outdated > 0
      ? [{ key: 'outdated', label: isRu ? 'Требуют обновления' : 'Needs update', count: fleetStats.outdated }]
      : []),
  ];

  return (
    <div className="mx-auto w-full max-w-7xl space-y-4">
      <PageHero
        title={t('nodes.title')}
        subtitle={t('nodes.subtitle')}
        icon={<Server className="h-4 w-4" />}
        badge={
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {fleetStats.online}/{fleetStats.total} {isRu ? 'онлайн' : 'online'}
          </Badge>
        }
        actions={
          <>
            <ViewModeToggle value={viewMode} onChange={setViewMode} isRu={isRu} />
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" loading={checkingAll || upgradingAll || joinBusy}>
                  <MoreHorizontal className="h-4 w-4" />
                  <span>{isRu ? 'Действия' : 'Actions'}</span>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-60">
                <DropdownMenuItem
                  disabled={nodes.length === 0 || checkingAll}
                  onClick={handleCheckAll}
                >
                  <Activity className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Проверить все ноды' : 'Check All Nodes'}</span>
                </DropdownMenuItem>
                {fleetStats.outdated > 0 && (
                  <DropdownMenuItem
                    disabled={upgradingAll}
                    onClick={handleUpgradeAllAgents}
                  >
                    <Download className="h-3.5 w-3.5 text-amber-500" />
                    <span>
                      {isRu
                        ? `Обновить все агенты (${fleetStats.outdated})`
                        : `Upgrade All Agents (${fleetStats.outdated})`}
                    </span>
                  </DropdownMenuItem>
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  disabled={joinBusy}
                  onClick={async () => {
                    setJoinBusy(true);
                    try {
                      const res = await nodesApi.createJoinToken();
                      setJoinCmd({ command: res.command, ttlMinutes: res.ttlMinutes });
                    } catch (err) {
                      toast({ title: getApiErrorMessage(err), variant: 'destructive' });
                    } finally {
                      setJoinBusy(false);
                    }
                  }}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Добавить одной командой' : 'One-command Add'}</span>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setInstallModal({ open: true, defaultTab: 'scenarios' })}>
                  <Layers className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Сценарии установки (4 режима)' : 'Setup Guide (4 modes)'}</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button size="sm" onClick={openCreate}>
              <Plus className="h-4 w-4" />
              {t('nodes.addNode')}
            </Button>
          </>
        }
      />

      {joinCmd && (
        <Card>
          <CardContent className="space-y-2 p-4">
            <p className="text-sm font-medium">
              {isRu
                ? `Выполните на новом сервере от root (токен одноразовый, действует ${joinCmd.ttlMinutes} мин):`
                : `Run on the new server as root (single-use token, valid ${joinCmd.ttlMinutes} min):`}
            </p>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">{joinCmd.command}</pre>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(joinCmd.command);
                    toast({ title: isRu ? 'Скопировано' : 'Copied', variant: 'success' });
                  } catch {
                    toast({ title: isRu ? 'Не удалось скопировать' : 'Copy failed', variant: 'destructive' });
                  }
                }}
              >
                {isRu ? 'Копировать' : 'Copy'}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setJoinCmd(null)}>
                {isRu ? 'Скрыть' : 'Hide'}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Fleet 4-column segmented metrics strip */}
      <div className="sable-card grid grid-cols-2 divide-y divide-border rounded-lg border border-border bg-card sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        <div className="p-3">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Server className="h-3.5 w-3.5 text-emerald-500 dark:text-emerald-400" />
            <span>{isRu ? 'Статус нод' : 'Nodes Online'}</span>
          </div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums">
            {fleetStats.online}
            <span className="text-sm font-normal text-muted-foreground">/{fleetStats.total}</span>
            {fleetStats.offline > 0 && (
              <span className="ml-2 text-xs font-medium text-red-500">
                {fleetStats.offline} {isRu ? 'офлайн' : 'offline'}
              </span>
            )}
          </div>
        </div>
        <div className="p-3">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Cpu className="h-3.5 w-3.5 text-violet-500 dark:text-violet-400" />
            <span>{isRu ? 'Средняя нагрузка' : 'Avg Load'}</span>
          </div>
          <div className="mt-1 font-mono text-sm font-semibold tabular-nums">
            CPU {fleetStats.avgCpu != null ? `${fleetStats.avgCpu.toFixed(1)}%` : '—'}
            <span className="mx-1.5 text-border">·</span>
            RAM {fleetStats.avgMem != null ? `${fleetStats.avgMem.toFixed(1)}%` : '—'}
          </div>
        </div>
        <div className="p-3">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Activity className="h-3.5 w-3.5 text-cyan-500 dark:text-cyan-400" />
            <span>{isRu ? 'Трафик флота' : 'Fleet Traffic'}</span>
          </div>
          <div className="mt-1 font-mono text-sm font-semibold tabular-nums">
            {formatBytes(fleetStats.totalTraffic, { locale: language })}
            <span className="ml-2 text-xs font-normal text-muted-foreground">
              ↓{formatBytes(fleetStats.totalDown, { compact: true, locale: language })} ↑{formatBytes(fleetStats.totalUp, { compact: true, locale: language })}
            </span>
          </div>
        </div>
        <div className="p-3">
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Signal className="h-3.5 w-3.5 text-sky-500 dark:text-sky-400" />
            <span>{isRu ? 'Инбаунды / Пинг' : 'Inbounds / Ping'}</span>
          </div>
          <div className="mt-1 font-mono text-sm font-semibold tabular-nums">
            {fleetStats.totalInbounds} {isRu ? 'инб.' : 'inb.'}
            <span className="mx-1.5 text-border">·</span>
            {fleetStats.avgPing != null ? `${Math.round(fleetStats.avgPing)} ms` : '— ms'}
          </div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <Card>
        <CardHeader className="py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <StatusFilterPills items={statusTabs} value={statusFilter} onChange={setStatusFilter} />

            <div className="relative w-full sm:w-72">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                data-page-search="true"
                placeholder={isRu ? 'Поиск ноды, хоста, страны, протокола...' : t('common.search')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="pl-9"
              />
            </div>
          </div>
        </CardHeader>
      </Card>

      {/* Main Content */}
      {isLoading ? (
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2 2xl:grid-cols-3">
          <Skeleton className="h-64 w-full rounded-lg" />
          <Skeleton className="h-64 w-full rounded-lg" />
        </div>
      ) : filtered.length === 0 ? (
        <RackEmptyState
          icon={Server}
          title={t('common.noData')}
          description={
            nodes.length === 0
              ? isRu
                ? 'Добавьте первую серверную ноду для запуска прокси-протоколов.'
                : 'Add your first proxy server node to start serving protocols.'
              : isRu
                ? 'Попробуйте сбросить фильтры или поисковый запрос.'
                : 'Try adjusting your filters or search query.'
          }
          action={
            nodes.length === 0 ? (
              <Button size="sm" onClick={openCreate}>
                <Plus className="h-4 w-4" />
                {t('nodes.addNode')}
              </Button>
            ) : undefined
          }
        />
      ) : viewMode === 'blades' ? (
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2 2xl:grid-cols-3">
          {filtered.map((n) => (
            <NodeBladeCard
              key={n.id}
              node={n}
              isRu={isRu}
              busyAction={busyAction?.id === n.id ? busyAction.action : null}
              onAction={(id, action) => actionMut.mutate({ id, action })}
              onEdit={openEdit}
              onOpenInstall={openInstallCmd}
              onOpenLogs={setLogsNode}
            />
          ))}
        </div>
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="data-table w-full text-sm">
                <thead className="bg-muted/40">
                  <tr className="border-b border-border/80 text-left text-xs text-muted-foreground">
                    <th className="py-1.5 px-2">{isRu ? 'Нода' : 'Node'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Адрес / Пинг' : 'Endpoint / Ping'}</th>
                    <th className="py-1.5 px-2">{t('common.status')}</th>
                    <th className="py-1.5 px-2">CPU / RAM</th>
                    <th className="py-1.5 px-2">{isRu ? 'Трафик' : 'Traffic'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Протоколы' : 'Protocols'}</th>
                    <th className="py-1.5 px-2">{isRu ? 'Ядра' : 'Cores'}</th>
                    <th className="py-1.5 px-2 text-right">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((n) => {
                    const rowUptime = n.uptime ?? n.nodeMetrics?.[0]?.uptime ?? null;
                    return (
                    <tr key={n.id} className="border-b border-border/60 last:border-b-0 hover:bg-accent/35">
                      <td className="py-1.5 px-2 font-medium">
                        <Link to={`/nodes/${n.id}`} className="hover:text-primary flex items-center gap-2">
                          <span
                            className={cn(
                              'h-2 w-2 shrink-0 rounded-full',
                              n.status === 'ONLINE'
                                ? 'bg-emerald-500'
                                : n.status === 'MAINTENANCE'
                                  ? 'bg-amber-500'
                                  : 'bg-red-500',
                            )}
                          />
                          <span>{n.name}</span>
                        </Link>
                      </td>
                      <td className="py-1.5 px-2 font-mono text-xs space-y-1">
                        <div>
                          {n.host}:{n.port}
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          <span
                            className={cn(
                              'inline-flex items-center gap-1 rounded border px-1.5 py-0 text-[10px]',
                              latencyBadgeClass(n.lastPingMs),
                            )}
                          >
                            <Signal className="h-2.5 w-2.5" />
                            {n.lastPingMs != null ? `${n.lastPingMs} ms` : '—'}
                          </span>
                          <span className="inline-flex items-center gap-1 rounded border border-border/70 bg-muted/40 px-1.5 py-0 text-[10px] text-muted-foreground">
                            <Clock className="h-2.5 w-2.5" />
                            {n.status === 'ONLINE' && rowUptime != null
                              ? `↑ ${formatUptime(rowUptime, isRu)}`
                              : '—'}
                          </span>
                        </div>
                      </td>
                      <td className="py-1.5 px-2">
                        <Badge variant={statusBadgeVariant(n.status)}>{n.status}</Badge>
                      </td>
                      <td className="py-1.5 px-2 text-xs tabular-nums min-w-[140px]">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="w-7 text-[10px] text-muted-foreground">CPU</span>
                            <MeterBar value={n.cpuUsage} tone="emerald" className="h-1 flex-1" />
                            <span className="w-10 text-right font-mono">
                              {n.cpuUsage != null ? `${n.cpuUsage.toFixed(0)}%` : '—'}
                            </span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="w-7 text-[10px] text-muted-foreground">RAM</span>
                            <MeterBar value={n.memUsage} tone="cyan" className="h-1 flex-1" />
                            <span className="w-10 text-right font-mono">
                              {n.memUsage != null ? `${n.memUsage.toFixed(0)}%` : '—'}
                            </span>
                          </div>
                        </div>
                      </td>
                      <td className="py-1.5 px-2 font-mono text-xs tabular-nums">
                        <div className="text-emerald-400">
                          ↓ {formatBytes(n.netDownload ?? 0, { locale: language })}
                        </div>
                        <div className="text-cyan-400">
                          ↑ {formatBytes(n.netUpload ?? 0, { locale: language })}
                        </div>
                      </td>
                      <td className="py-1.5 px-2">
                        <div className="flex flex-wrap gap-1 max-w-[200px]">
                          {(n.inbounds ?? []).map((ib) => (
                            <span
                              key={ib.id}
                              className={cn(
                                'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium',
                                PROTOCOL_COLORS[ib.protocol],
                              )}
                            >
                              {ib.protocol}:{ib.port}
                            </span>
                          ))}
                          {(n.inbounds ?? []).length === 0 && (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </div>
                      </td>
                      <td className="py-1.5 px-2 font-mono text-[11px] text-muted-foreground">
                        <div>
                          {[
                            n.xrayVersion && `Xray ${n.xrayVersion}`,
                            n.singboxVersion && `SB ${n.singboxVersion}`,
                            n.naiveVersion && `Naive ${n.naiveVersion}`,
                            n.mieruVersion && `Mieru ${n.mieruVersion}`,
                            n.telemtVersion && `telemt ${n.telemtVersion}`,
                          ]
                            .filter(Boolean)
                            .join(' · ') || '—'}
                        </div>
                        {n.agentUpdateAvailable && (
                          <Badge variant="warning" className="mt-1 px-1.5 py-0 text-[10px]">
                            {isRu ? 'Обновление агента' : 'Agent update'}
                          </Badge>
                        )}
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button size="sm" variant="secondary" asChild className="h-8 gap-1 px-2.5 text-xs">
                            <Link to={`/nodes/${n.id}`}>
                              <span>{t('common.open')}</span>
                              <ArrowRight className="h-3.5 w-3.5" />
                            </Link>
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-8 gap-1 px-2.5 text-xs"
                            loading={busyAction?.id === n.id && busyAction.action === 'push'}
                            onClick={() => actionMut.mutate({ id: n.id, action: 'push' })}
                          >
                            <UploadCloud className="h-3.5 w-3.5" />
                            <span>{t('nodes.sync')}</span>
                          </Button>

                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-8 w-8"
                                aria-label={t('common.actions')}
                              >
                                <MoreHorizontal className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-52">
                              <DropdownMenuItem onClick={() => setLogsNode(n)}>
                                <Terminal className="h-3.5 w-3.5" />
                                <span>{isRu ? 'Поток логов' : 'Live Logs'}</span>
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => openInstallCmd(n)}>
                                <Server className="h-3.5 w-3.5" />
                                <span>{t('nodes.installCmd')}</span>
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => actionMut.mutate({ id: n.id, action: 'check' })}>
                                <Activity className="h-3.5 w-3.5 text-primary" />
                                <span>{t('nodes.healthCheck')}</span>
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => actionMut.mutate({ id: n.id, action: 'restart' })}
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                                <span>{t('nodes.restartCores')}</span>
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => openEdit(n)}>
                                <Edit className="h-3.5 w-3.5" />
                                <span>{t('common.edit')}</span>
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                onClick={() => actionMut.mutate({ id: n.id, action: 'delete' })}
                                className="text-red-500 dark:text-red-400 focus:text-red-500 dark:focus:text-red-400"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                                <span>{t('nodes.deleteNode')}</span>
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Create / Edit Modal */}
      <Dialog open={modalOpen} onOpenChange={setModalOpen}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>
              {editing
                ? isRu
                  ? `Редактировать ноду: ${editing.name}`
                  : `Edit Node: ${editing.name}`
                : t('nodes.addNode')}
            </DialogTitle>
            <DialogDescription>
              {editing
                ? isRu
                  ? 'Обновите адрес, порты и метаданные сервера.'
                  : 'Update node endpoint, ports, and location metadata.'
                : isRu
                  ? 'Сервер может быть ещё пустым — после сохранения вы получите команду установки и автоматического подключения по WSS.'
                  : 'The VPS can still be empty — saving generates a 1-line install & WSS pairing command.'}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{isRu ? 'Название' : 'Name'}</Label>
                <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="EU-Frankfurt-1" />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Домен / IP' : 'Host / Domain'}</Label>
                <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder="node1.example.com" />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Основной порт' : 'Proxy Port'}</Label>
                <Input type="number" value={port} onChange={(e) => setPort(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Порт агента (API)' : 'Worker API Port'}</Label>
                <Input type="number" placeholder="2222" value={apiPort} onChange={(e) => setApiPort(e.target.value)} />
              </div>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label>{isRu ? 'Секрет ноды (мин. 16 симв.)' : 'Node Secret (min 16 chars)'}</Label>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-6 px-2 text-xs"
                  onClick={() => setSecret(generateNodeSecret(24))}
                >
                  <Sparkles className="h-3 w-3" /> {isRu ? 'Сгенерировать' : 'Generate'}
                </Button>
              </div>
              <Input
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={
                  editing
                    ? isRu
                      ? 'Оставьте пустым, чтобы не менять'
                      : 'Leave blank to keep existing secret'
                    : isRu
                      ? 'Минимум 16 символов'
                      : 'Min 16 characters'
                }
                className="font-mono text-xs"
              />
            </div>
            <div className="grid gap-2 sm:grid-cols-3">
              <div className="space-y-1.5">
                <Label>{isRu ? 'Страна' : 'Country'}</Label>
                <Input value={country} onChange={(e) => setCountry(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Город' : 'City'}</Label>
                <Input value={city} onChange={(e) => setCity(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>{isRu ? 'Провайдер (ISP)' : 'ISP'}</Label>
                <Input value={isp} onChange={(e) => setIsp(e.target.value)} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>{isRu ? 'Теги (через запятую)' : 'Tags (comma-separated)'}</Label>
              <Input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="eu, reality" />
            </div>
            <div className="flex items-center justify-between rounded-lg border px-3 py-2">
              <Label>{isRu ? 'Активна' : 'Active'}</Label>
              <Switch checked={active} onCheckedChange={setActive} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setModalOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="button"
              onClick={() => saveMut.mutate()}
              loading={saveMut.isPending}
              disabled={!name.trim() || !host.trim()}
            >
              {t('common.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Install & Pairing Wizard Modal */}
      <NodeInstallModal
        open={installModal.open}
        onOpenChange={(o) => !o && setInstallModal({ open: false })}
        nodeId={installModal.nodeId}
        initialData={installModal.initialData}
        defaultTab={installModal.defaultTab}
      />

      {/* Quick Slide-over Logs Drawer */}
      <Sheet open={Boolean(logsNode)} onOpenChange={(o) => !o && setLogsNode(null)}>
        <SheetContent size="2xl">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-primary" />
              <span>{logsNode?.name}</span>
              {logsNode && (
                <span className="font-mono text-xs font-normal text-muted-foreground">
                  {logsNode.host}
                </span>
              )}
            </SheetTitle>
            <SheetDescription>
              {isRu
                ? 'Поток логов агента и прокси-ядер в реальном времени.'
                : 'Live agent and proxy core log stream.'}
            </SheetDescription>
          </SheetHeader>
          <SheetBody>
            {logsNode && <NodeLogViewer nodeId={logsNode.id} />}
          </SheetBody>
        </SheetContent>
      </Sheet>
    </div>
  );
}
