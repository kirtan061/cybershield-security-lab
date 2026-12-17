import React from 'react';

export function RadarChart({ axes = [] }) {
  const safeAxes = axes.length === 5
    ? axes
    : [
        { key: 'email', label: 'Email Auth', score: 0 },
        { key: 'tls', label: 'CA / TLS', score: 0 },
        { key: 'dnssec', label: 'DNSSEC', score: 0 },
        { key: 'edge', label: 'Edge Stack', score: 0 },
        { key: 'rdap', label: 'Registrar', score: 0 },
      ];

  const cx = 150;
  const cy = 128;
  const maxR = 68;
  const rings = [0.25, 0.5, 0.75, 1];

  const pointAt = (index, ratio) => {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / safeAxes.length;
    return {
      x: cx + Math.cos(angle) * maxR * ratio,
      y: cy + Math.sin(angle) * maxR * ratio,
    };
  };

  const dataPoints = safeAxes.map((axis, i) => pointAt(i, Math.max(0.08, (axis.score || 0) / 100)));
  const dataPath = dataPoints.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ') + ' Z';

  return (
    <div className="rounded-md border border-[#1E2633] bg-[#0B0F17] p-4 flex flex-col justify-between h-full">
      <div className="flex items-center justify-between mb-1">
        <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#8B949E]">
          5-Axis Posture Radar
        </p>
        <span className="font-mono text-[10px] text-[#34D399]">LIVE TELEMETRY</span>
      </div>

      <svg viewBox="0 0 300 256" className="w-full max-w-[290px] mx-auto" role="img" aria-label="Domain Security Radar">
        <defs>
          <radialGradient id="cs-radar-fill" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="#10B981" stopOpacity="0.45" />
            <stop offset="100%" stopColor="#06B6D4" stopOpacity="0.14" />
          </radialGradient>
        </defs>

        {rings.map((r) => {
          const pts = safeAxes.map((_, i) => pointAt(i, r));
          const d = pts.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ') + ' Z';
          return <path key={r} d={d} fill="none" stroke="#1E2733" strokeWidth="1" />;
        })}

        {safeAxes.map((axis, i) => {
          const edge = pointAt(i, 1);
          const labelPos = pointAt(i, 1.32);
          return (
            <g key={axis.key}>
              <line x1={cx} y1={cy} x2={edge.x} y2={edge.y} stroke="#1E2733" strokeWidth="1" />
              <text
                x={labelPos.x}
                y={labelPos.y + 3}
                textAnchor="middle"
                className="fill-[#94A3B8] text-[9.5px] font-mono font-semibold"
              >
                {axis.label}
              </text>
            </g>
          );
        })}

        <path d={dataPath} fill="url(#cs-radar-fill)" stroke="#34D399" strokeWidth="2" />

        {dataPoints.map((pt, i) => (
          <circle key={safeAxes[i].key} cx={pt.x} cy={pt.y} r="3.5" fill="#10B981" stroke="#0B0F17" strokeWidth="1.5" />
        ))}
      </svg>

      <div className="grid grid-cols-5 gap-1 pt-1 border-t border-[#161D28]">
        {safeAxes.map((axis) => (
          <div key={axis.key} className="text-center">
            <p className="font-mono text-[11px] font-bold text-white">{axis.score}%</p>
            <p className="truncate font-mono text-[9px] text-[#64748B]">{axis.key.toUpperCase()}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
