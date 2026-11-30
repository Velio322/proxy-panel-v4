import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface NodeTelemetryPoint {
  time: string;
  cpu: number;
  mem: number;
}

interface NodeTelemetryChartProps {
  data: NodeTelemetryPoint[];
}

export function NodeTelemetryChart({ data }: NodeTelemetryChartProps) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <defs>
          <linearGradient id="nodeCpuGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
            <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="nodeMemGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.32} />
            <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
        <XAxis
          dataKey="time"
          tick={{ fontSize: 11, fill: 'hsl(var(--muted-foreground))' }}
        />
        <YAxis
          domain={[0, 100]}
          width={42}
          tickFormatter={(v) => `${v}%`}
          tick={{ fontSize: 11, fill: 'hsl(var(--muted-foreground))' }}
        />
        <Tooltip
          formatter={(val: number, key: string) => [
            `${val.toFixed(1)}%`,
            key === 'cpu' ? 'CPU' : 'RAM',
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
          dataKey="cpu"
          stroke="#10b981"
          strokeWidth={2}
          fill="url(#nodeCpuGrad)"
        />
        <Area
          type="monotone"
          dataKey="mem"
          stroke="#06b6d4"
          strokeWidth={2}
          fill="url(#nodeMemGrad)"
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
