import React from 'react';
import { LayoutGrid, List } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/core-utils';

export interface PageHeroProps {
  title: string;
  subtitle?: string;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
  actions?: React.ReactNode;
  meta?: React.ReactNode;
  className?: string;
}

export function PageHero({
  title,
  subtitle,
  icon,
  badge,
  actions,
  meta,
  className,
}: PageHeroProps) {
  return (
    <div className={cn('border-b border-border pb-3.5', className)}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            {icon && <span className="shrink-0 text-primary">{icon}</span>}
            <h1 className="text-lg font-semibold tracking-tight text-foreground">{title}</h1>
            {badge}
          </div>
          {subtitle && (
            <p className="max-w-3xl text-xs text-muted-foreground">{subtitle}</p>
          )}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {meta && <div className="mt-3 border-t border-border/70 pt-2.5">{meta}</div>}
    </div>
  );
}

export interface RackEmptyStateProps {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

export function RackEmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
}: RackEmptyStateProps) {
  return (
    <div
      className={cn(
        'rounded-lg border border-dashed border-border bg-card/40 px-6 py-10 text-center',
        className,
      )}
    >
      <div className="mx-auto max-w-md space-y-2.5">
        <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-md border border-border bg-muted/50 text-muted-foreground">
          <Icon className="h-4 w-4" />
        </div>
        <div className="space-y-1">
          <div className="text-sm font-medium text-foreground">{title}</div>
          {description && (
            <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
          )}
        </div>
        {action && <div className="flex justify-center pt-1">{action}</div>}
      </div>
    </div>
  );
}

export interface StatusFilterPillItem {
  key: string;
  label: string;
  count?: number;
  dotClass?: string;
}

export interface StatusFilterPillsProps {
  items: StatusFilterPillItem[];
  value: string;
  onChange: (key: string) => void;
  className?: string;
}

export function StatusFilterPills({ items, value, onChange, className }: StatusFilterPillsProps) {
  return (
    <div className={cn('flex flex-wrap items-center gap-1', className)}>
      {items.map((item) => {
        const active = value === item.key;
        return (
          <button
            key={item.key}
            type="button"
            onClick={() => onChange(item.key)}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-all',
              active
                ? 'border-primary/50 bg-primary/15 text-foreground shadow-sm'
                : 'border-border/70 bg-background/60 text-muted-foreground hover:border-foreground/25 hover:text-foreground',
            )}
          >
            {item.dotClass && <span className={cn('h-1.5 w-1.5 rounded-full', item.dotClass)} />}
            <span>{item.label}</span>
            {item.count !== undefined && (
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                {item.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export interface ViewModeToggleProps {
  value: 'blades' | 'table';
  onChange: (v: 'blades' | 'table') => void;
  isRu: boolean;
}

export function ViewModeToggle({ value, onChange, isRu }: ViewModeToggleProps) {
  return (
    <div className="sable-inset inline-flex rounded-md border border-border p-0.5">
      <Button
        type="button"
        size="sm"
        variant={value === 'blades' ? 'secondary' : 'ghost'}
        className="h-7 gap-1 px-2.5 text-xs"
        onClick={() => onChange('blades')}
      >
        <LayoutGrid className="h-3.5 w-3.5" />
        <span>{isRu ? 'Карточки' : 'Blades'}</span>
      </Button>
      <Button
        type="button"
        size="sm"
        variant={value === 'table' ? 'secondary' : 'ghost'}
        className="h-7 gap-1 px-2.5 text-xs"
        onClick={() => onChange('table')}
      >
        <List className="h-3.5 w-3.5" />
        <span>{isRu ? 'Таблица' : 'Table'}</span>
      </Button>
    </div>
  );
}

export interface SplitBarSegment {
  pct: number;
  className: string;
}

export function SplitBar({
  segments,
  className,
}: {
  segments: SplitBarSegment[];
  className?: string;
}) {
  return (
    <div className={cn('telemetry-track flex h-1.5 w-full overflow-hidden rounded-full', className)}>
      {segments.map((seg, idx) =>
        seg.pct > 0 ? (
          <div
            key={idx}
            className={cn('h-full transition-all duration-300', seg.className)}
            style={{ width: `${Math.max(0, Math.min(100, seg.pct))}%` }}
          />
        ) : null,
      )}
    </div>
  );
}
