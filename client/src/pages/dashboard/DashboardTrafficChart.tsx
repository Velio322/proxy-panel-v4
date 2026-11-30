import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatBytes } from '@/lib/core-utils';
import type { Language } from '@/types';

export interface DashboardTrafficPoint {
  day: string;
  upload: number;
  download: number;
}

interface DashboardTrafficChartProps {
  data: DashboardTrafficPoint[];
  language: Language;
  downloadLabel: string;
  uploadLabel: string;
}

export function DashboardTrafficChart({
  data,
  language,
  downloadLabel,
  uploadLabel,
}: DashboardTrafficChartProps) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <defs>
          <linearGradient id="dashDlGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#10b981" stopOpacity={0.38} />
            <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="dashUlGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
            <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
        <XAxis
          dataKey="day"
          tick={{ fontSize: 11, fill: 'hsl(var(--muted-foreground))' }}
        />
        <YAxis
          width={56}
          tickFormatter={(v) => formatBytes(v, { compact: true, locale: language })}
          tick={{ fontSize: 11, fill: 'hsl(var(--muted-foreground))' }}
        />
        <Tooltip
          formatter={(v: number, name: string) => [
            formatBytes(v, { locale: language }),
            name === 'download' ? downloadLabel : uploadLabel,
          ]}
          contentStyle={{
            backgroundColor: 'hsl(var(--popover))',
            borderColor: 'hsl(var(--border))',
            borderRadius: '10px',
            color: 'hsl(var(--popover-foreground))',
            fontSize: '12px',
          }}
        />
        <Area
          type="monotone"
          dataKey="download"
          stackId="1"
          stroke="#10b981"
          strokeWidth={2}
          fill="url(#dashDlGrad)"
        />
        <Area
          type="monotone"
          dataKey="upload"
          stackId="1"
          stroke="#06b6d4"
          strokeWidth={2}
          fill="url(#dashUlGrad)"
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
