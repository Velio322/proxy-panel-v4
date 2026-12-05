import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Check,
  Clock,
  Copy,
  Cpu,
  Edit,
  HardDrive,
  MoreHorizontal,
  RefreshCw,
  Server,
  Signal,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  formatRelativeAgo,
  formatUptime,
  latencyBadgeClass,
} from '@/components/nodes/NodeTelemetryPrimitives';
import { cn } from '@/lib/core-utils';
import type { Language, NodeItem, NodeStatus } from '@/types';
import { useCopyFeedback } from '@/hooks/use-copy-feedback';

interface NodeBladeCardProps {
  node: NodeItem;
  isRu: boolean;
  language: Language;
  busyAction: string | null;
  onAction: (id: string, action: 'check' | 'push' | 'restart' | 'delete') => void;
  onEdit: (node: NodeItem) => void;
  onOpenInstall: (node: NodeItem) => void;
  onOpenLogs?: (node: NodeItem) => void;
}

function statusTheme(status: NodeStatus) {
  switch (status) {
    case 'ONLINE':
      return {
        surface: 'border-border border-l-2 border-l-emerald-500/65 hover:border-primary/45',
        rail: null,
        dot: 'bg-emerald-500',
        badgeVariant: 'success' as const,
        badgeClass: '',
      };
    case 'MAINTENANCE':
      return {
        surface: 'border-border border-l-2 border-l-amber-500 hover:border-primary/45',
        rail: null,
        dot: 'bg-amber-500',
        badgeVariant: 'warning' as const,
        badgeClass: '',
      };
    default:
      return {
        surface: 'border-border border-l-2 border-l-red-500 hover:border-primary/45',
        rail: null,
        dot: 'bg-red-500',
        badgeVariant: 'destructive' as const,
        badgeClass: '',
      };
  }
}

function loadToneClass(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) return 'text-muted-foreground';
  if (value >= 85) return 'text-red-500';
  if (value >= 65) return 'text-amber-500';
  return 'text-emerald-500';
}

export function NodeBladeCard({
  node,
  isRu,
  busyAction,
  onAction,
  onEdit,
  onOpenInstall,
  onOpenLogs,
}: Omit<NodeBladeCardProps, 'language'>) {
  const [copiedHost, copyHost] = useCopyFeedback(1400);

  const isOnline = node.status === 'ONLINE';
  const rawUptime = node.uptime ?? node.nodeMetrics?.[0]?.uptime ?? null;
  const hasUptime = isOnline && rawUptime != null && Number.isFinite(rawUptime);
  const cpu = node.cpuUsage ?? null;

  const theme = statusTheme(node.status);

  const handleCopyEndpoint = () => copyHost(`${node.host}:${node.port}`);

  return (
    <div
      data-node-status={node.status}
      className={cn(
        'sable-card sable-card-interactive relative flex flex-col overflow-hidden rounded-lg border bg-card',
        theme.surface,
      )}
    >
      {/* Row 1: identity + quick action dock */}
      <div className="flex items-center gap-2 p-2.5">
        <span className={cn('h-2 w-2 shrink-0 rounded-full', theme.dot)} aria-hidden="true" />
        <Link
          to={`/nodes/${node.id}`}
          className="min-w-0 flex-1 break-words text-sm font-semibold tracking-tight transition-colors hover:text-primary"
        >
          {node.name}
        </Link>
        <Badge variant={theme.badgeVariant} className={cn('shrink-0 font-mono text-[11px]', theme.badgeClass)}>
          {node.status}
        </Badge>
        {node.agentUpdateAvailable && (
          <Badge
            variant="warning"
            className="shrink-0 text-[11px]"
            title={
              node.panelVersion
                ? `${node.version || '—'} → ${node.panelVersion}`
                : undefined
            }
          >
            {isRu ? 'Апдейт' : 'Update'}
          </Badge>
        )}

        <div className="flex shrink-0 items-center gap-1">
          <Button
            size="icon"
            variant="outline"
            className="h-7 w-7"
            loading={busyAction === 'check'}
            disabled={Boolean(busyAction)}
            onClick={() => onAction(node.id, 'check')}
            aria-label={isRu ? 'Проверить ноду' : 'Check node'}
            title={isRu ? 'Проверить' : 'Check'}
          >
            <Activity className="h-3.5 w-3.5 text-muted-foreground" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="h-7 w-7"
            loading={busyAction === 'push'}
            disabled={Boolean(busyAction)}
            onClick={() => onAction(node.id, 'push')}
            aria-label={isRu ? 'Синхронизировать конфиг' : 'Push config'}
            title={isRu ? 'Синхронизировать конфиг' : 'Push config'}
          >
            <UploadCloud className="h-3.5 w-3.5" />
          </Button>
          {onOpenLogs && (
            <Button
              size="icon"
              variant="outline"
              className="h-7 w-7"
              onClick={() => onOpenLogs(node)}
              aria-label={isRu ? 'Логи ноды' : 'Node logs'}
              title={isRu ? 'Логи' : 'Logs'}
            >
              <Terminal className="h-3.5 w-3.5" />
            </Button>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button size="icon" variant="ghost" className="h-7 w-7" aria-label={isRu ? 'Ещё действия' : 'More actions'}>
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuItem onClick={() => onAction(node.id, 'restart')}>
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{isRu ? 'Рестарт ядер' : 'Restart Cores'}</span>
              </DropdownMenuItem>
              {onOpenLogs && (
                <DropdownMenuItem onClick={() => onOpenLogs(node)}>
                  <Terminal className="h-3.5 w-3.5" />
                  <span>{isRu ? 'Поток логов' : 'Live Logs'}</span>
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onClick={() => onEdit(node)}>
                <Edit className="h-3.5 w-3.5" />
                <span>{isRu ? 'Изменить параметры' : 'Edit Node'}</span>
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => onOpenInstall(node)}>
                <Server className="h-3.5 w-3.5" />
                <span>{isRu ? 'Команда установки' : 'Install Command'}</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onClick={() => onAction(node.id, 'delete')}
                className="text-red-500 dark:text-red-400 focus:text-red-500 dark:focus:text-red-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{isRu ? 'Удалить ноду' : 'Delete Node'}</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Row 2: compact vitals — ping, CPU, RAM, endpoint */}
      <div className="flex flex-wrap items-center gap-1.5 border-t border-border bg-muted/20 px-2.5 py-2 text-xs">
        <button
          type="button"
          onClick={handleCopyEndpoint}
          className="inline-flex min-w-0 max-w-[16rem] items-center gap-1 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-foreground transition-colors hover:border-muted-foreground/50"
          title={isRu ? 'Скопировать адрес' : 'Copy host:port'}
        >
          <span className="break-all">
            {node.host}:{node.port}
          </span>
          {copiedHost ? (
            <Check className="h-3 w-3 shrink-0 text-emerald-500" />
          ) : (
            <Copy className="h-3 w-3 shrink-0 text-muted-foreground" />
          )}
        </button>

        <span
          className={cn(
            'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums',
            latencyBadgeClass(node.lastPingMs),
          )}
          title={isRu ? 'Пинг' : 'Ping'}
        >
          <Signal className="h-3 w-3 shrink-0" />
          {node.lastPingMs != null ? `${node.lastPingMs} ms` : '— ms'}
        </span>

        <span
          className={cn(
            'inline-flex items-center gap-1 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums',
            loadToneClass(cpu),
          )}
          title="CPU"
        >
          <Cpu className="h-3 w-3 shrink-0" />
          {cpu != null ? `${cpu.toFixed(1)}%` : '—'}
        </span>

        <span
          className={cn(
            'inline-flex items-center gap-1 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums',
            loadToneClass(node.memUsage),
          )}
          title="RAM"
        >
          <HardDrive className="h-3 w-3 shrink-0" />
          {node.memUsage != null ? `${node.memUsage.toFixed(1)}%` : '—'}
        </span>

        {hasUptime && (
          <span
            className="inline-flex items-center gap-1 rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground tabular-nums"
            title={isRu ? 'Аптайм сервера' : 'Node uptime'}
          >
            <Clock className="h-3 w-3 shrink-0" />
            {formatUptime(rawUptime, isRu)}
          </span>
        )}

        <span className="flex-1" />

        <span className="text-[11px] text-muted-foreground">
          {formatRelativeAgo(node.lastCheckAt, isRu)}
        </span>
        <Link
          to={`/nodes/${node.id}`}
          className="inline-flex items-center gap-0.5 rounded border border-border bg-background px-2 py-0.5 text-[11px] font-medium text-foreground transition-colors hover:bg-accent"
          title={isRu ? 'Открыть ноду' : 'Open node'}
        >
          {isRu ? 'Консоль' : 'Console'}
          <ArrowRight className="h-3 w-3" />
        </Link>
      </div>
    </div>
  );
}
