import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return 'bg-red-500/15 text-red-300 border-red-500/40';
    case 'high':
      return 'bg-orange-500/15 text-orange-300 border-orange-500/40';
    case 'medium':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    case 'low':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    default:
      return 'bg-slate-700/60 text-slate-300 border-slate-600';
  }
}

export function statusBadgeClass(status: string): string {
  switch (status) {
    case 'Resolved':
    case 'Mitigated':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    case 'InProgress':
      return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40';
    case 'Assigned':
      return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40';
    case 'AcceptedRisk':
      return 'bg-purple-500/15 text-purple-300 border-purple-500/40';
    case 'FalsePositive':
      return 'bg-slate-600/30 text-slate-300 border-slate-500/40';
    default:
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  }
}

export function priorityColorClass(score: number): string {
  if (score >= 80) return 'text-red-400 bg-red-500/15 border-red-500/40';
  if (score >= 60) return 'text-orange-400 bg-orange-500/15 border-orange-500/40';
  if (score >= 35) return 'text-amber-300 bg-amber-500/15 border-amber-500/40';
  return 'text-slate-300 bg-slate-800 border-slate-700';
}

/** Only allow http(s) links from external data (feeds, ticketing systems); anything else renders inert. */
export function safeHref(url?: string | null): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url, window.location.origin);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}
