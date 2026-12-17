import React, { useEffect, useState } from 'react';
import { PackageSearch, ShieldAlert, CheckCircle2, ExternalLink, Copy, Check, RefreshCw } from 'lucide-react';
import { parseDependencyManifest, scanDependenciesOsv } from '../utils/security';

const MANIFEST_PRESETS = [
  {
    id: 'node_vuln',
    label: 'Node / Express Audit',
    content: `{
  "name": "sample-api-service",
  "dependencies": {
    "lodash": "4.17.20",
    "express": "4.17.1",
    "jsonwebtoken": "8.5.1",
    "axios": "0.21.1"
  }
}`,
  },
  {
    id: 'python_vuln',
    label: 'Python / Django Audit',
    content: `Django==4.1.2
requests==2.28.1
urllib3==1.26.14
Pillow==9.3.0`,
  },
  {
    id: 'modern_clean',
    label: 'Clean React 19 Stack',
    content: `{
  "name": "cybershield-ui",
  "dependencies": {
    "react": "19.2.0",
    "react-dom": "19.2.0",
    "lucide-react": "0.475.0"
  }
}`,
  },
];

export function CveScannerTab({ onScanResult }) {
  const [manifestText, setManifestText] = useState(MANIFEST_PRESETS[0].content);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [report, setReport] = useState(null);
  const [copiedFix, setCopiedFix] = useState(false);

  const runCveScan = async (sourceText) => {
    const raw = sourceText ?? manifestText;
    const parsed = parseDependencyManifest(raw);
    if (parsed.length === 0) {
      setError('Paste a valid package.json, requirements.txt, or pkg@version list.');
      return;
    }

    setLoading(true);
    setError('');
    try {
      const result = await scanDependenciesOsv(parsed);
      setReport(result);
      onScanResult?.(result);
    } catch (err) {
      setError(err.message || 'OSV vulnerability scan failed.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runCveScan(MANIFEST_PRESETS[0].content);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const fixCommands = (report?.items || [])
    .filter((i) => i.fixedVersion)
    .reduce((acc, item) => {
      const key = `${item.ecosystem}:${item.package}`;
      if (!acc[key]) {
        acc[key] = item.ecosystem === 'PyPI' ? `pip install "${item.package}>=${item.fixedVersion}"` : `npm install ${item.package}@${item.fixedVersion}`;
      }
      return acc;
    }, {});

  const fixScript = Object.values(fixCommands).join('\n');

  const copyFix = async () => {
    if (!fixScript) return;
    try {
      await navigator.clipboard.writeText(fixScript);
      setCopiedFix(true);
      setTimeout(() => setCopiedFix(false), 1600);
    } catch {
      setCopiedFix(false);
    }
  };

  const severityBadge = (sev) => {
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#F87171]';
    if (sev === 'MODERATE' || sev === 'MEDIUM') return 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]';
    return 'border-[#06B6D4]/40 bg-[#06B6D4]/10 text-[#67E8F9]';
  };

  return (
    <div className="space-y-5">
      <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <PackageSearch className="h-4 w-4 text-[#34D399]" />
            <span className="font-mono text-xs font-bold text-white">Manifest / Dependency Input</span>
            <span className="font-mono text-[10px] text-[#64748B]">npm package.json • PyPI requirements.txt</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {MANIFEST_PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  setManifestText(p.content);
                  runCveScan(p.content);
                }}
                className="rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 font-mono text-[11px] font-medium text-[#CBD5E1] hover:border-[#10B981]/60 hover:text-white"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <textarea
          rows={7}
          value={manifestText}
          onChange={(e) => setManifestText(e.target.value)}
          spellCheck={false}
          aria-label="Dependency manifest input"
          className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs leading-relaxed text-[#79C0FF] focus:border-[#10B981] focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-[11px] text-[#64748B]">
            Queries live advisories from Google Open Source Vulnerabilities (<span className="font-mono text-[#94A3B8]">api.osv.dev</span>).
          </p>
          <button
            type="button"
            disabled={loading}
            onClick={() => runCveScan()}
            className="inline-flex items-center gap-2 rounded bg-[#10B981] px-4 py-2 text-xs font-bold text-[#052E16] hover:bg-[#34D399] disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Scanning OSV.dev...' : 'Scan Live CVEs'}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 p-3.5 text-xs font-medium text-[#F87171]">
          {error}
        </div>
      )}

      {report && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
              <p className="font-mono text-[10px] uppercase tracking-wider text-[#8B949E]">Packages Scanned</p>
              <p className="mt-1 font-mono text-2xl font-bold text-white">{report.totalDeps}</p>
            </div>
            <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
              <p className="font-mono text-[10px] uppercase tracking-wider text-[#8B949E]">Affected Dependencies</p>
              <p className={`mt-1 font-mono text-2xl font-bold ${report.vulnerableDeps > 0 ? 'text-[#F87171]' : 'text-[#34D399]'}`}>
                {report.vulnerableDeps}
              </p>
            </div>
            <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
              <p className="font-mono text-[10px] uppercase tracking-wider text-[#8B949E]">Matched Advisories</p>
              <p className={`mt-1 font-mono text-2xl font-bold ${report.totalVulns > 0 ? 'text-[#FCD34D]' : 'text-[#34D399]'}`}>
                {report.totalVulns}
              </p>
            </div>
          </div>

          {fixScript && (
            <div className="rounded-md border border-[#1E2633] bg-[#0B0F17] p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#34D399]">
                  Automated Upgrade Commands
                </span>
                <button
                  type="button"
                  onClick={copyFix}
                  className="inline-flex items-center gap-1.5 rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 text-xs font-semibold text-[#E2E8F0] hover:border-[#10B981]/50"
                >
                  {copiedFix ? <Check className="h-3.5 w-3.5 text-[#34D399]" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedFix ? 'Copied' : 'Copy Upgrades'}
                </button>
              </div>
              <pre className="rounded border border-[#1E2633] bg-[#070A0F] p-3 font-mono text-xs text-[#E2E8F0] overflow-x-auto">
                {fixScript}
              </pre>
            </div>
          )}

          {report.items.length === 0 ? (
            <div className="rounded-md border border-[#10B981]/40 bg-[#10B981]/10 p-5 flex items-center gap-3 text-sm font-medium text-[#34D399]">
              <CheckCircle2 className="h-5 w-5 shrink-0" />
              <span>Zero known vulnerabilities reported by OSV.dev for all {report.totalDeps} pinned packages.</span>
            </div>
          ) : (
            <div className="space-y-3">
              {report.items.map((item, idx) => (
                <div
                  key={`${item.package}-${item.id}-${idx}`}
                  className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <ShieldAlert className="h-4 w-4 text-[#F87171]" />
                      <span className="font-mono text-sm font-bold text-white">
                        {item.package}@{item.version}
                      </span>
                      <span className="rounded bg-[#1E2633] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                        {item.ecosystem}
                      </span>
                      <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${severityBadge(item.severity)}`}>
                        {item.severity}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      {item.cve && (
                        <span className="rounded border border-[#334155] bg-[#0B0F17] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#79C0FF]">
                          {item.cve}
                        </span>
                      )}
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#34D399] hover:underline"
                      >
                        {item.id}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  </div>
                  <p className="text-xs text-[#CBD5E1] leading-relaxed">{item.summary}</p>
                  {item.fixedVersion && (
                    <p className="font-mono text-[11px] text-[#34D399]">
                      Patched in version: <strong>{item.fixedVersion}</strong>
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
