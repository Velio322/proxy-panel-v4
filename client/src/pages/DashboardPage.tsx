import { Suspense, lazy, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';

const DashboardTrafficChart = lazy(() =>
  import('@/pages/dashboard/DashboardTrafficChart').then((m) => ({
    default: m.DashboardTrafficChart,
  })),
);
import {
  Activity,
  ArrowRight,
  Clock,
  Cpu,
  LayoutDashboard,
  Plus,
  ScrollText,
  Server,
  Signal,
  Users,
  HardDrive,
  Network,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { PageHero, RackEmptyState } from '@/components/ui/PagePrimitives';
import { MeterBar, formatUptime, latencyBadgeClass } from '@/components/nodes/NodeTelemetryPrimitives';
import { dashboardApi, monitoringApi, nodesApi } from '@/lib/api';
import {
  PROTOCOL_COLORS,
  cn,
  formatBps,
  formatBytes,
  formatDate,
  formatDateTime,
} from '@/lib/core-utils';
import { useTranslation } from '@/lib/i18n';
import { useAuthStore, useUiStore } from '@/lib/store';

function auditBadgeVariant(action: string) {
  const up = action.toUpperCase();
  if (up.includes('CREATE') || up.includes('ADD') || up.includes('ENABLE')) return 'success' as const;
  if (up.includes('DELETE') || up.includes('BAN') || up.includes('DROP')) return 'destructive' as const;
  if (up.includes('UPDATE') || up.includes('PUSH') || up.includes('RESTART')) return 'default' as const;
  return 'secondary' as const;
}

export function DashboardPage() {
  const { t } = useTranslation();
  const role = useAuthStore((s) => s.user?.role);
  const isAdmin = role === 'SUPER_ADMIN' || role === 'ADMIN';
  const timezone = useUiStore((s) => s.timezone);
  const language = useUiStore((s) => s.language);
  const [days, setDays] = useState(14);
  const isRu = language === 'ru';

  const { data: overview, isLoading: overviewLoading } = useQuery({
    queryKey: ['dashboard-overview'],
    queryFn: () => dashboardApi.overview(),
    refetchInterval: 30_000,
  });

  const { data: nodes = [], isLoading: nodesLoading } = useQuery({
    queryKey: ['nodes'],
    queryFn: () => nodesApi.list(),
    refetchInterval: 30_000,
  });

  const { data: chart = [] } = useQuery({
    queryKey: ['dashboard-chart', days],
    queryFn: () => dashboardApi.trafficChart(days),
  });

  const { data: topClients = [] } = useQuery({
    queryKey: ['dashboard-top-clients'],
    queryFn: () => dashboardApi.topClients(7, 6),
  });

  const { data: recentAudit = [] } = useQuery({
    queryKey: ['dashboard-recent-audit'],
    queryFn: () => dashboardApi.recentAudit(6),
    enabled: isAdmin,
    retry: false,
  });

  const { data: hostTelemetry } = useQuery({
    queryKey: ['monitoring-host'],
    queryFn: () => monitoringApi.host(),
    enabled: isAdmin,
    refetchInterval: 20_000,
    retry: false,
  });

  const chartData = chart.map((pt) => ({
    day: formatDate(pt.day, { month: 'short', day: 'numeric' }, timezone),
    upload: Number(pt.upload || 0),
    download: Number(pt.download || 0),
  }));

  const periodTotals = useMemo(() => {
    let ul = 0;
    let dl = 0;
    for (const pt of chartData) {
      ul += pt.upload;
      dl += pt.download;
    }
    return { ul, dl, total: ul + dl };
  }, [chartData]);

  const cpuPct =
    hostTelemetry && hostTelemetry.cpu.usagePercent >= 0
      ? Math.min(100, Math.max(0, hostTelemetry.cpu.usagePercent))
      : null;
  const memPct =
    hostTelemetry && hostTelemetry.memory.usagePercent >= 0
      ? Math.min(100, Math.max(0, hostTelemetry.memory.usagePercent))
      : null;
  const diskPct =
    hostTelemetry?.disk && hostTelemetry.disk.usagePercent >= 0
      ? Math.min(100, Math.max(0, hostTelemetry.disk.usagePercent))
      : null;

  const clientsTotal = overview?.clients.total ?? 0;

  const nodesTotal = overview?.nodes.total ?? 0;

  const monthUl = overview?.traffic.month.upload ?? 0;
  const monthDl = overview?.traffic.month.download ?? 0;
  const monthTotal = monthUl + monthDl;

  const maxTopClientBytes = useMemo(() => {
    let max = 0;
    for (const tc of topClients) {
      const sum = Number(tc._sum.upload || 0) + Number(tc._sum.download || 0);
      if (sum > max) max = sum;
    }
    return max;
  }, [topClients]);

  return (
    <div className="space-y-4">
      <PageHero
        title={t('dashboard.title')}
        subtitle={t('dashboard.subtitle')}
        icon={<LayoutDashboard className="h-4 w-4" />}
        badge={
          overview?.onlineUsers !== undefined ? (
            <Badge variant="success" className="gap-1.5 tabular-nums">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {t('dashboard.onlineBadge', { count: overview.onlineUsers })}
            </Badge>
          ) : undefined
        }
        actions={
          <>
            <Button size="sm" asChild>
              <Link to="/clients?create=1">
                <Users className="h-3.5 w-3.5" />
                {t('dashboard.newClient')}
              </Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/nodes?create=1">
                <Server className="h-3.5 w-3.5" />
                {t('dashboard.newNode')}
              </Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/inbounds?create=1">
                <Network className="h-3.5 w-3.5" />
                {t('dashboard.newProtocol')}
              </Link>
            </Button>
          </>
        }
      />

      {/* Unified 4-column segmented metrics bar */}
      <div className="sable-card grid grid-cols-2 divide-y divide-border rounded-lg border border-border bg-card sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        <Link to="/clients" className="group block p-3.5 transition-colors hover:bg-muted/35">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Users className="h-3.5 w-3.5 text-sky-500 dark:text-sky-400" />
              <span>{isRu ? 'Клиенты' : 'Clients'}</span>
            </span>
            <ArrowRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100" />
          </div>
          {overviewLoading ? (
            <Skeleton className="mt-2 h-6 w-24" />
          ) : (
            <>
              <div className="mt-1 font-mono text-xl font-semibold tracking-tight tabular-nums text-foreground">
                {clientsTotal}
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground tabular-nums">
                <span>
                  {overview?.clients.active ?? 0} {isRu ? 'акт.' : 'active'}
                </span>
                {(overview?.clients.banned ?? 0) > 0 && (
                  <span className="text-red-500">
                    · {overview?.clients.banned} {isRu ? 'блок.' : 'banned'}
                  </span>
                )}
              </div>
            </>
          )}
        </Link>

        <Link to="/nodes" className="group block p-3.5 transition-colors hover:bg-muted/35">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5 text-emerald-500 dark:text-emerald-400" />
              <span>{isRu ? 'Ноды и протоколы' : 'Nodes & Inbounds'}</span>
            </span>
            <ArrowRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100" />
          </div>
          {overviewLoading ? (
            <Skeleton className="mt-2 h-6 w-24" />
          ) : (
            <>
              <div className="mt-1 font-mono text-xl font-semibold tracking-tight tabular-nums text-foreground">
                {overview?.nodes.online ?? 0}
                <span className="text-sm font-normal text-muted-foreground">/{nodesTotal}</span>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground tabular-nums">
                <span>
                  {overview?.inbounds.total ?? 0} {isRu ? 'инбаундов' : 'inbounds'}
                </span>
                {(overview?.nodes.offline ?? 0) > 0 && (
                  <span className="text-red-500">
                    · {overview?.nodes.offline} {isRu ? 'офлайн' : 'offline'}
                  </span>
                )}
                {(overview?.expiringToday ?? 0) > 0 && (
                  <span className="text-amber-500">
                    · {isRu ? 'ист. сегодня' : 'expiring'}: {overview?.expiringToday}
                  </span>
                )}
              </div>
            </>
          )}
        </Link>

        <Link to="/monitoring" className="group block p-3.5 transition-colors hover:bg-muted/35">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-cyan-500 dark:text-cyan-400" />
              <span>{isRu ? 'Трафик (месяц)' : 'Traffic (Month)'}</span>
            </span>
            <ArrowRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100" />
          </div>
          {overviewLoading ? (
            <Skeleton className="mt-2 h-6 w-28" />
          ) : (
            <>
              <div className="mt-1 font-mono text-xl font-semibold tracking-tight tabular-nums text-foreground">
                {formatBytes(monthTotal, { locale: language })}
              </div>
              <div className="mt-1 font-mono text-xs text-muted-foreground tabular-nums">
                <span className="text-emerald-500">
                  ↓ {formatBps(hostTelemetry?.network.downloadBps, language)}
                </span>{' '}
                ·{' '}
                <span className="text-sky-500">
                  ↑ {formatBps(hostTelemetry?.network.uploadBps, language)}
                </span>
              </div>
            </>
          )}
        </Link>

        <Link to="/monitoring" className="group block p-3.5 transition-colors hover:bg-muted/35">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-violet-500 dark:text-violet-400" />
              <span>{isRu ? 'Хост панели' : 'Panel Host'}</span>
            </span>
            <ArrowRight className="h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-100" />
          </div>
          <div className="mt-1 flex items-baseline gap-2 font-mono text-sm font-semibold tabular-nums text-foreground">
            <span>CPU {cpuPct != null ? `${cpuPct.toFixed(0)}%` : '—'}</span>
            <span className="text-border">·</span>
            <span>RAM {memPct != null ? `${memPct.toFixed(0)}%` : '—'}</span>
            {diskPct != null && (
              <>
                <span className="text-border">·</span>
                <span className={diskPct >= 90 ? 'text-red-500' : diskPct >= 80 ? 'text-amber-500' : undefined}>
                  {diskPct.toFixed(0)}% {isRu ? 'диск' : 'disk'}
                </span>
              </>
            )}
          </div>
          <div className="mt-1.5 font-mono text-xs text-muted-foreground tabular-nums">
            {isRu ? 'Аптайм:' : 'Up:'} {formatUptime(hostTelemetry?.uptime.hostSeconds, isRu)}
          </div>
        </Link>
      </div>

      {/* Live Nodes Rack Overview */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between pb-2">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-muted-foreground" />
            <CardTitle>{t('dashboard.nodesCard')}</CardTitle>
            <Badge variant="outline" className="font-mono text-[11px] tabular-nums">
              {nodes.filter((n) => n.status === 'ONLINE').length}/{nodes.length}
            </Badge>
          </div>
          <Button size="sm" variant="outline" asChild>
            <Link to="/nodes">
              <span>{isRu ? 'Все ноды' : 'All nodes'}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </Button>
        </CardHeader>
        <CardContent>
          {nodesLoading ? (
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
              <Skeleton className="h-28 w-full rounded-lg" />
              <Skeleton className="h-28 w-full rounded-lg" />
              <Skeleton className="h-28 w-full rounded-lg" />
            </div>
          ) : nodes.length === 0 ? (
            <RackEmptyState
              icon={Server}
              title={t('dashboard.nodesEmpty')}
              description={
                isRu
                  ? 'Добавьте первую серверную ноду для приёма клиентского трафика.'
                  : 'Add your first proxy server node to start serving client traffic.'
              }
              action={
                <Button size="sm" asChild>
                  <Link to="/nodes?create=1">
                    <Plus className="h-3.5 w-3.5" /> {t('dashboard.addFirstNode')}
                  </Link>
                </Button>
              }
            />
          ) : (
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
              {nodes.slice(0, 6).map((n) => {
                const inbounds = [...(n.inbounds ?? [])].sort((a, b) => a.port - b.port);
                const statusBorder =
                  n.status === 'ONLINE'
                    ? 'border-l-2 border-l-emerald-500/65'
                    : n.status === 'MAINTENANCE'
                      ? 'border-l-2 border-l-amber-500'
                      : 'border-l-2 border-l-red-500';
                return (
                  <div
                    key={n.id}
                    className={cn(
                      'sable-card sable-card-interactive rounded-lg border border-border bg-card p-3 hover:border-primary/40',
                      statusBorder,
                    )}
                  >
                    <div className="space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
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
                            <Link
                              to={`/nodes/${n.id}`}
                              className="min-w-0 break-words text-sm font-semibold hover:text-primary transition-colors"
                            >
                              {n.name}
                            </Link>
                            {n.country && (
                              <Badge variant="outline" className="px-1.5 py-0 font-mono text-[11px]">
                                {n.country}
                              </Badge>
                            )}
                          </div>
                          <div className="mt-0.5 min-w-0 break-words font-mono text-xs text-muted-foreground">
                            {n.host}:{n.port}
                          </div>
                        </div>
                        <span
                          className={cn(
                            'inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] tabular-nums',
                            latencyBadgeClass(n.lastPingMs),
                          )}
                        >
                          <Signal className="h-2.5 w-2.5" />
                          {n.lastPingMs != null ? `${n.lastPingMs} ms` : '—'}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2 font-mono text-xs text-muted-foreground tabular-nums">
                        <span className="inline-flex min-w-0 items-center gap-1">
                          <Cpu className="h-3 w-3" />
                          <span className="font-medium text-foreground">
                            {n.cpuUsage != null ? `${n.cpuUsage.toFixed(0)}%` : '—'}
                          </span>
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <HardDrive className="h-3 w-3" />
                          <span className="font-medium text-foreground">
                            {n.memUsage != null ? `${n.memUsage.toFixed(0)}%` : '—'}
                          </span>
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-1">
                          {inbounds.slice(0, 3).map((ib) => (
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
                          {inbounds.length > 3 && (
                            <Badge variant="outline" className="px-1.5 py-0 text-[11px]">
                              +{inbounds.length - 3}
                            </Badge>
                          )}
                          {inbounds.length === 0 && (
                            <span className="text-xs text-muted-foreground">
                              {isRu ? '0 протоколов' : '0 inbounds'}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Traffic Chart + Panel Host Instrument Cluster */}
      <div className="grid gap-3 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
            <div>
              <CardTitle>{t('dashboard.trafficHistory')}</CardTitle>
              <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-xs tabular-nums">
                <span className="text-emerald-400">
                  ↓ {formatBytes(periodTotals.dl, { locale: language })}
                </span>
                <span className="text-cyan-400">
                  ↑ {formatBytes(periodTotals.ul, { locale: language })}
                </span>
                <span className="text-muted-foreground">
                  Σ {formatBytes(periodTotals.total, { locale: language })}
                </span>
              </div>
            </div>
            <div className="flex gap-1">
              {[7, 14, 30].map((d) => (
                <Button
                  key={d}
                  size="sm"
                  variant={days === d ? 'default' : 'outline'}
                  onClick={() => setDays(d)}
                  className="h-7 px-2.5 text-xs tabular-nums"
                >
                  {d} {isRu ? 'дн' : 'd'}
                </Button>
              ))}
            </div>
          </CardHeader>
          <CardContent className="h-56">
            <Suspense fallback={<Skeleton className="h-full w-full rounded-lg" />}>
              <DashboardTrafficChart
                data={chartData}
                language={language}
                downloadLabel={t('dashboard.downloadLabel')}
                uploadLabel={t('dashboard.uploadLabel')}
              />
            </Suspense>
          </CardContent>
        </Card>

        {/* Panel Host Instrument Card */}
        <Card className="flex flex-col justify-between">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-primary" />
              <span>{t('dashboard.systemHealth')}</span>
            </CardTitle>
            <Badge variant="outline" className="font-mono text-[10px]">
              {hostTelemetry?.cpu.count ? `${hostTelemetry.cpu.count} vCPU` : 'HOST'}
            </Badge>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-border/70 bg-background/50 px-2 py-1.5 font-mono tabular-nums">
              <span className="inline-flex items-center gap-1">
                <Cpu className="h-3 w-3 text-emerald-400" />
                <span className="font-bold text-foreground">{cpuPct !== null ? `${cpuPct.toFixed(0)}%` : '—'}</span>
                <span className="text-muted-foreground">CPU</span>
              </span>
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <HardDrive className="h-3 w-3 text-cyan-400" />
                <span className="font-semibold text-foreground">{memPct !== null ? `${memPct.toFixed(0)}%` : '—'}</span>
                RAM
                <span>
                  {hostTelemetry?.memory.usedBytes && hostTelemetry?.memory.totalBytes
                    ? `${formatBytes(hostTelemetry.memory.usedBytes, { compact: true, locale: language })} / ${formatBytes(hostTelemetry.memory.totalBytes, { compact: true, locale: language })}`
                    : ''}
                </span>
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 font-mono text-[11px] tabular-nums">
              <div className="rack-inset rounded-lg p-2">
                <div className="text-[10px] uppercase text-muted-foreground">Load Avg</div>
                <div className="mt-0.5 font-semibold text-foreground">
                  {hostTelemetry?.cpu.loadAverage
                    ? hostTelemetry.cpu.loadAverage.map((v) => v.toFixed(2)).join(' / ')
                    : '—'}
                </div>
              </div>
              <div className="rack-inset rounded-lg p-2">
                <div className="text-[10px] uppercase text-muted-foreground">
                  {isRu ? 'Аптайм' : 'Uptime'}
                </div>
                <div className="mt-0.5 font-semibold text-foreground">
                  {formatUptime(hostTelemetry?.uptime.hostSeconds, isRu)}
                </div>
              </div>
              <div className="rack-inset rounded-lg p-2">
                <div className="text-[10px] uppercase text-muted-foreground">TCP / UDP</div>
                <div className="mt-0.5 font-semibold text-foreground">
                  {hostTelemetry?.connections.establishedTcp ?? '—'} /{' '}
                  {hostTelemetry?.connections.udpSockets ?? '—'}
                </div>
              </div>
              <div className="rack-inset rounded-lg p-2">
                <div className="text-[10px] uppercase text-muted-foreground">
                  {isRu ? 'Сеть ↑/↓' : 'Net ↑/↓'}
                </div>
                <div className="mt-0.5 break-words font-semibold text-emerald-400 min-w-0">
                  ↓ {formatBps(hostTelemetry?.network.downloadBps, language)}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Top Clients & Recent Activity */}
      <div className="grid gap-3 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-2">
              <Users className="h-4 w-4 text-primary" />
              <span>{t('dashboard.topClients')}</span>
            </CardTitle>
            <Button size="sm" variant="ghost" asChild className="h-7 px-2 text-xs">
              <Link to="/clients">
                <span>{isRu ? 'Все клиенты' : 'All clients'}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent>
            {topClients.length === 0 ? (
              <RackEmptyState
                icon={Users}
                title={t('dashboard.noTrafficYet')}
                description={
                  isRu
                    ? 'Статистика появится после подключения первых клиентов.'
                    : 'Traffic rankings will appear once clients start transferring data.'
                }
              />
            ) : (
              <div className="space-y-2">
                {topClients.map((tc, idx) => {
                  const ul = Number(tc._sum.upload || 0);
                  const dl = Number(tc._sum.download || 0);
                  const total = ul + dl;
                  const share = maxTopClientBytes > 0 ? Math.round((total / maxTopClientBytes) * 100) : 0;
                  return (
                    <Link
                      key={tc.clientId}
                      to={`/clients/${tc.clientId}/traffic`}
                      className="rack-inset block rounded-xl p-2 text-xs transition-colors hover:border-primary/45"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-primary/15 font-mono text-[10px] font-bold text-primary">
                            #{idx + 1}
                          </span>
                          <span className="font-semibold break-words min-w-0">
                            {tc.client?.username ?? tc.clientId}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 font-mono tabular-nums">
                          <span className="text-[11px] text-emerald-400">
                            ↓ {formatBytes(dl, { compact: true, locale: language })}
                          </span>
                          <span className="text-[11px] text-cyan-400">
                            ↑ {formatBytes(ul, { compact: true, locale: language })}
                          </span>
                          <span className="font-bold text-foreground">
                            {formatBytes(total, { locale: language })}
                          </span>
                        </div>
                      </div>
                      <MeterBar value={share} tone="emerald" className="mt-2 h-1" />
                    </Link>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-2">
              <ScrollText className="h-4 w-4 text-primary" />
              <span>{t('dashboard.recentAudit')}</span>
            </CardTitle>
            <Button size="sm" variant="ghost" asChild className="h-7 px-2 text-xs">
              <Link to="/audit">
                <span>{isRu ? 'Весь журнал' : 'Full log'}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent>
            {recentAudit.length === 0 ? (
              <RackEmptyState
                icon={ScrollText}
                title={t('dashboard.noAuditYet')}
                description={
                  isRu
                    ? 'События администрирования будут отображаться здесь.'
                    : 'Administrative actions and changes will be recorded here.'
                }
              />
            ) : (
              <div className="space-y-2">
                {recentAudit.map((entry) => (
                  <div
                    key={entry.id}
                    className="rack-inset flex items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Badge variant={auditBadgeVariant(entry.action)} className="font-mono text-[10px]">
                        {entry.action}
                      </Badge>
                      <span className="break-words font-medium text-foreground min-w-0">{entry.resource}</span>
                      {entry.user && (
                        <span className="shrink-0 font-mono text-[11px] text-primary">
                          @{entry.user.username}
                        </span>
                      )}
                    </div>
                    <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[11px] text-muted-foreground tabular-nums">
                      <Clock className="h-3 w-3" />
                      {formatDateTime(entry.createdAt, timezone)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
