import { useId, useRef, useState } from "react";
import { useTween } from "./hooks";

export interface Series { name: string; data: number[]; color: string }

function smooth(pts: [number, number][]): string {
  if (!pts.length) return "";
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1], [x1, y1] = pts[i], cx = (x0 + x1) / 2;
    d += ` C${cx.toFixed(1)},${y0.toFixed(1)} ${cx.toFixed(1)},${y1.toFixed(1)} ${x1.toFixed(1)},${y1.toFixed(1)}`;
  }
  return d;
}

const W = 600;

export function Area({ series, height = 150, fmt = (v: number) => String(Math.round(v)), max, mini = false, grid = !mini }: {
  series: Series[]; height?: number; fmt?: (v: number) => string; max?: number; mini?: boolean; grid?: boolean;
}) {
  const id = useId().replace(/:/g, "");
  const ref = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const n = Math.max(0, ...series.map((s) => s.data.length));
  const top = max ?? Math.max(1, ...series.flatMap((s) => s.data)) * 1.15;
  const H = 100;
  const xy = (s: Series): [number, number][] => s.data.map((v, i) => [(i / Math.max(1, n - 1)) * W, H - (Math.min(v, top) / top) * (H - 4) - 2]);
  const onMove = (e: React.PointerEvent) => {
    const r = ref.current!.getBoundingClientRect();
    setHover(Math.max(0, Math.min(n - 1, Math.round(((e.clientX - r.left) / r.width) * (n - 1)))));
  };
  return (
    <div ref={ref} className="area" style={{ height }} onPointerMove={mini ? undefined : onMove} onPointerLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
        <defs>
          {series.map((s, i) => (
            <linearGradient key={i} id={`${id}g${i}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor={s.color} stopOpacity=".35" /><stop offset="1" stopColor={s.color} stopOpacity="0" />
            </linearGradient>
          ))}
        </defs>
        {grid && [25, 50, 75].map((y) => <line key={y} x1="0" x2={W} y1={y} y2={y} className="gl" />)}
        {series.map((s, i) => {
          const p = xy(s);
          if (!p.length) return null;
          const d = smooth(p);
          return (
            <g key={i}>
              <path d={`${d} L${W},${H} L0,${H} Z`} fill={`url(#${id}g${i})`} />
              <path d={d} fill="none" stroke={s.color} strokeWidth={mini ? 1.6 : 2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
            </g>
          );
        })}
        {hover !== null && <line x1={(hover / Math.max(1, n - 1)) * W} x2={(hover / Math.max(1, n - 1)) * W} y1="0" y2={H} className="hl" vectorEffect="non-scaling-stroke" />}
      </svg>
      {hover !== null && (
        <div className="tip" style={{ left: `${(hover / Math.max(1, n - 1)) * 100}%`, transform: `translateX(${hover > n * 0.7 ? "-105%" : "8px"})` }}>
          {series.map((s) => <div key={s.name}><i style={{ background: s.color }} /> {s.name}: <b className="mono">{fmt(s.data[hover] ?? 0)}</b></div>)}
        </div>
      )}
    </div>
  );
}

export function Gauge({ value, max = 100, label, text, sub, color = "var(--accent)" }: {
  value: number; max?: number; label: string; text: (v: number) => string; sub?: string; color?: string;
}) {
  const v = useTween(value);
  const r = 44, c = 2 * Math.PI * r, arc = c * 0.75, k = Math.min(1, Math.max(0, v / max));
  return (
    <div className="gauge">
      <svg viewBox="0 0 110 110">
        <circle cx="55" cy="55" r={r} className="gtrack" style={{ strokeDasharray: `${arc} ${c}` }} transform="rotate(135 55 55)" />
        <circle cx="55" cy="55" r={r} className="gval" style={{ stroke: color, strokeDasharray: `${arc * k} ${c}` }} transform="rotate(135 55 55)" />
      </svg>
      <div className="gc"><div className="gt mono">{text(v)}</div><div className="gl2">{label}</div>{sub && <div className="gs">{sub}</div>}</div>
    </div>
  );
}
