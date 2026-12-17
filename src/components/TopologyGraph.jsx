import React, { useState } from 'react';
import { Server, Mail, Lock, ShieldCheck, Globe } from 'lucide-react';

export function TopologyGraph({ report }) {
  const [selectedId, setSelectedId] = useState('edge');

  if (!report) return null;

  const spfCheck = report.checks.find((c) => c.id === 'spf');
  const dmarcCheck = report.checks.find((c) => c.id === 'dmarc');
  const caaCheck = report.checks.find((c) => c.id === 'caa');
  const dnssecCheck = report.checks.find((c) => c.id === 'dnssec');

  const emailOk = Boolean(spfCheck?.passed && dmarcCheck?.passed);
  const edgeOk = report.aRecords.length > 0;
  const rdapOk = Boolean(report.rdap?.transferLocked);

  const nodes = [
    {
      id: 'domain',
      title: report.domain,
      sub: `Grade ${report.grade} (${report.score}/100)`,
      status: report.score >= 80 ? 'ok' : report.score >= 50 ? 'warn' : 'bad',
      x: 24,
      y: 96,
      w: 158,
      h: 58,
      icon: Globe,
      detail: `NS: ${report.nsRecords?.slice(0, 2).join(', ') || 'Authoritative zone resolved via DoH'}`,
    },
    {
      id: 'edge',
      title: 'Edge & Network',
      sub: report.geo ? `${report.geo.asn || 'AS'} • ${report.geo.country}` : `${report.aRecords.length} A / ${report.aaaaRecords.length} AAAA`,
      status: edgeOk && report.aaaaRecords.length > 0 ? 'ok' : edgeOk ? 'warn' : 'bad',
      x: 236,
      y: 34,
      w: 176,
      h: 58,
      icon: Server,
      detail: report.geo
        ? `IPv4: ${report.geo.ip} | Provider: ${report.geo.org} | Location: ${report.geo.city}, ${report.geo.country}`
        : `IPv4: ${report.aRecords.join(', ') || 'None'} | IPv6: ${report.aaaaRecords.length > 0 ? 'Enabled' : 'None'}`,
    },
    {
      id: 'rdap',
      title: 'Registrar & RDAP',
      sub: report.rdap ? (report.rdap.transferLocked ? 'Transfer Locked' : 'Lock Unverified') : 'Registry Metadata',
      status: rdapOk ? 'ok' : report.rdap ? 'warn' : 'warn',
      x: 236,
      y: 156,
      w: 176,
      h: 58,
      icon: ShieldCheck,
      detail: report.rdap
        ? `Registrar: ${report.rdap.registrar} | Expiry: ${report.rdap.daysUntilExpiry != null ? `${report.rdap.daysUntilExpiry}d left` : 'N/A'} | Statuses: ${report.rdap.statuses.slice(0, 2).join(', ') || 'Standard'}`
        : 'RDAP registry metadata unavailable for this TLD.',
    },
    {
      id: 'mail',
      title: 'Email Anti-Spoof',
      sub: `${emailOk ? 'SPF + DMARC' : 'Partial Policy'}${report.dkimSelectors?.length ? ` + DKIM` : ''}`,
      status: emailOk ? 'ok' : spfCheck?.passed || dmarcCheck?.passed ? 'warn' : 'bad',
      x: 472,
      y: 22,
      w: 184,
      h: 54,
      icon: Mail,
      detail: `SPF: ${spfCheck?.passed ? 'Pass' : 'Missing'} | DMARC: ${dmarcCheck?.passed ? 'Enforced' : 'Missing/Monitor'} | MTA-STS: ${report.mtaSts ? 'Active' : 'Missing'} | TLS-RPT: ${report.tlsRpt ? 'Active' : 'Missing'}`,
    },
    {
      id: 'caa',
      title: 'CA Pinning (CAA)',
      sub: caaCheck?.passed ? 'Issuers Restricted' : 'Unrestricted CAs',
      status: caaCheck?.passed ? 'ok' : 'bad',
      x: 472,
      y: 98,
      w: 184,
      h: 54,
      icon: Lock,
      detail: caaCheck?.detail,
    },
    {
      id: 'dnssec',
      title: 'Zone DNSSEC',
      sub: dnssecCheck?.passed ? 'Signed (AD Flag)' : 'Unsigned Zone',
      status: dnssecCheck?.passed ? 'ok' : 'warn',
      x: 472,
      y: 174,
      w: 184,
      h: 54,
      icon: ShieldCheck,
      detail: dnssecCheck?.detail,
    },
  ];

  const edges = [
    ['domain', 'edge'],
    ['domain', 'rdap'],
    ['edge', 'mail'],
    ['edge', 'caa'],
    ['rdap', 'dnssec'],
  ];

  const palette = {
    ok: { border: '#10B981', badge: '#34D399', bg: '#0E1918' },
    warn: { border: '#F59E0B', badge: '#FCD34D', bg: '#19150E' },
    bad: { border: '#EF4444', badge: '#F87171', bg: '#1B1012' },
  };

  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const selected = byId[selectedId] || nodes[1];

  return (
    <div className="rounded-md border border-[#1E2633] bg-[#0B0F17] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#8B949E]">
            Attack-Surface Infrastructure Topology
          </p>
          <p className="text-[11px] text-[#64748B]">Click any node to inspect live DNS, ASN/GeoIP, and ICANN RDAP telemetry.</p>
        </div>
        <div className="flex items-center gap-3 font-mono text-[10px]">
          <span className="inline-flex items-center gap-1 text-[#34D399]">
            <span className="h-2 w-2 rounded-full bg-[#10B981]" /> Hardened
          </span>
          <span className="inline-flex items-center gap-1 text-[#FCD34D]">
            <span className="h-2 w-2 rounded-full bg-[#F59E0B]" /> Review
          </span>
          <span className="inline-flex items-center gap-1 text-[#F87171]">
            <span className="h-2 w-2 rounded-full bg-[#EF4444]" /> Exposed
          </span>
        </div>
      </div>

      <div className="w-full overflow-x-auto">
        <svg viewBox="0 0 680 250" className="w-full min-w-[540px]" role="img" aria-label="Infrastructure Security Topology">
          {edges.map(([fromId, toId]) => {
            const a = byId[fromId];
            const b = byId[toId];
            const x1 = a.x + a.w;
            const y1 = a.y + a.h / 2;
            const x2 = b.x;
            const y2 = b.y + b.h / 2;
            const midX = (x1 + x2) / 2;
            const pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
            const lineColor = palette[b.status].border;
            return (
              <path
                key={`${fromId}-${toId}`}
                d={pathD}
                fill="none"
                stroke={lineColor}
                strokeOpacity="0.45"
                strokeWidth="1.75"
                strokeDasharray={b.status === 'bad' ? '4 3' : undefined}
              />
            );
          })}

          {nodes.map((node) => {
            const style = palette[node.status];
            const isSelected = node.id === selected.id;
            return (
              <g
                key={node.id}
                onClick={() => setSelectedId(node.id)}
                className="cursor-pointer"
              >
                <rect
                  x={node.x}
                  y={node.y}
                  width={node.w}
                  height={node.h}
                  rx="6"
                  fill={style.bg}
                  stroke={isSelected ? '#E2E8F0' : style.border}
                  strokeWidth={isSelected ? '1.8' : '1.1'}
                />
                <circle cx={node.x + 14} cy={node.y + 18} r="4" fill={style.border} />
                <text
                  x={node.x + 24}
                  y={node.y + 21}
                  className="fill-white text-[11px] font-sans font-bold"
                >
                  {node.title.length > 19 ? `${node.title.slice(0, 18)}…` : node.title}
                </text>
                <text
                  x={node.x + 14}
                  y={node.y + 40}
                  className="text-[9.5px] font-mono"
                  fill={style.badge}
                >
                  {node.sub.length > 26 ? `${node.sub.slice(0, 25)}…` : node.sub}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="rounded border border-[#1E2633] bg-[#070A0F] px-3.5 py-2.5 font-mono text-xs flex flex-wrap items-center justify-between gap-2">
        <span className="font-bold text-[#34D399]">{selected.title}</span>
        <span className="text-[#CBD5E1] text-[11px] break-all">{selected.detail}</span>
      </div>
    </div>
  );
}
